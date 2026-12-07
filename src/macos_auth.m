#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <stdint.h>
#include <string.h>

// Return codes:
//  0 = success
//  1 = not found (for get) / auth denied (for authenticate)
// <0 = OSStatus or internal error

int32_t openpass_keychain_get(
    const char *service_cstr,
    const char *account_cstr,
    uint8_t *out_buf,
    size_t out_len
) {
    if (!service_cstr || !account_cstr || !out_buf || out_len != 32) {
        return -50; // errSecParam
    }
    @autoreleasepool {
        NSString *service = [NSString stringWithUTF8String:service_cstr];
        NSString *account = [NSString stringWithUTF8String:account_cstr];
        if (!service || !account) {
            return -50;
        }
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: account,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
        };
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (status == errSecItemNotFound) {
            return 1;
        }
        if (status != errSecSuccess || result == NULL) {
            return (int32_t)status;
        }
        NSData *data = (__bridge_transfer NSData *)result;
        if ([data length] != out_len) {
            return -25291; // errSecNotAvailable / malformed length
        }
        memcpy(out_buf, [data bytes], out_len);
        return 0;
    }
}

int32_t openpass_keychain_set(
    const char *service_cstr,
    const char *account_cstr,
    const uint8_t *key_buf,
    size_t key_len
) {
    if (!service_cstr || !account_cstr || !key_buf || key_len != 32) {
        return -50;
    }
    @autoreleasepool {
        NSString *service = [NSString stringWithUTF8String:service_cstr];
        NSString *account = [NSString stringWithUTF8String:account_cstr];
        if (!service || !account) {
            return -50;
        }
        NSData *data = [NSData dataWithBytes:key_buf length:key_len];

        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: account,
        };
        NSDictionary *update = @{
            (__bridge id)kSecValueData: data,
            (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        };
        OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)update);
        if (status == errSecItemNotFound) {
            NSDictionary *attrs = @{
                (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrService: service,
                (__bridge id)kSecAttrAccount: account,
                (__bridge id)kSecAttrLabel: @"OpenPass Vault Master Key",
                (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                (__bridge id)kSecValueData: data,
            };
            status = SecItemAdd((__bridge CFDictionaryRef)attrs, NULL);
        }
        return (int32_t)status;
    }
}

int32_t openpass_keychain_delete(
    const char *service_cstr,
    const char *account_cstr
) {
    if (!service_cstr || !account_cstr) {
        return -50;
    }
    @autoreleasepool {
        NSString *service = [NSString stringWithUTF8String:service_cstr];
        NSString *account = [NSString stringWithUTF8String:account_cstr];
        if (!service || !account) {
            return -50;
        }
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: account,
        };
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecItemNotFound) {
            return 0;
        }
        return (int32_t)status;
    }
}

int32_t openpass_authenticate_owner(const char *reason_cstr) {
    if (!reason_cstr) {
        return -1;
    }
    @autoreleasepool {
        NSString *reason = [NSString stringWithUTF8String:reason_cstr];
        if (!reason || [reason length] == 0) {
            reason = @"Confirm OpenPass vault change";
        }
        LAContext *context = [[LAContext alloc] init];
        context.touchIDAuthenticationAllowableReuseDuration = 0;

        NSError *canEvalError = nil;
        if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&canEvalError]) {
            [context invalidate];
            return -2;
        }

        __block BOOL authenticated = NO;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication
                localizedReason:reason
                          reply:^(BOOL success, NSError * _Nullable error) {
            (void)error;
            authenticated = success;
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        [context invalidate];
        return authenticated ? 0 : 1;
    }
}

// ---------------------------------------------------------------------------
// Native macOS password reveal window (runs in short-lived `openpass reveal-ui`
// process on its main thread; secrets arrive via private stdin pipe only).
// ---------------------------------------------------------------------------

static NSString * const kOpenPassMaskedSecret = @"••••••••••••";

@interface OpenPassRevealController : NSObject <NSWindowDelegate>
@property (nonatomic, strong) NSPanel *panel;
@property (nonatomic, copy) NSString *secretValue;
@property (nonatomic, copy) NSString *usernameValue;
@property (nonatomic, strong) NSTextField *secretField;
@property (nonatomic, strong) NSButton *toggleButton;
@property (nonatomic, strong) NSTextField *statusLabel;
@property (nonatomic, assign) BOOL revealed;
@property (nonatomic, assign) BOOL windowClosed;
@property (nonatomic, assign) NSInteger clipboardChangeCount;
@property (nonatomic, strong) NSTimer *clipboardTimer;
@property (nonatomic, strong) NSTimer *autoCloseTimer;
@end

@implementation OpenPassRevealController

- (void)toggleSecret:(id)sender {
    (void)sender;
    self.revealed = !self.revealed;
    if (self.revealed) {
        self.secretField.stringValue = self.secretValue ?: @"";
        self.toggleButton.title = @"Hide";
    } else {
        self.secretField.stringValue = kOpenPassMaskedSecret;
        self.toggleButton.title = @"Show";
    }
}

- (void)copyUsername:(id)sender {
    (void)sender;
    if (!self.usernameValue || self.usernameValue.length == 0) {
        return;
    }
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:self.usernameValue forType:NSPasteboardTypeString];
    self.statusLabel.stringValue = @"Username copied.";
}

- (void)copySecret:(id)sender {
    (void)sender;
    if (!self.secretValue) {
        return;
    }
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    NSPasteboardItem *item = [[NSPasteboardItem alloc] init];
    [item setString:self.secretValue forType:NSPasteboardTypeString];
    // Mark concealed + transient so clipboard history managers ignore it.
    [item setData:[NSData data] forType:@"org.nspasteboard.ConcealedType"];
    [item setData:[NSData data] forType:@"org.nspasteboard.TransientType"];
    [pb writeObjects:@[item]];
    self.clipboardChangeCount = pb.changeCount;

    [self.clipboardTimer invalidate];
    self.clipboardTimer = [NSTimer scheduledTimerWithTimeInterval:30.0
                                                           target:self
                                                         selector:@selector(clearClipboardIfUnchanged:)
                                                         userInfo:nil
                                                          repeats:NO];
    self.statusLabel.stringValue = @"Copied — clears in 30s.";
}

- (void)clearClipboardIfUnchanged:(NSTimer *)timer {
    (void)timer;
    self.clipboardTimer = nil;
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    if (pb.changeCount == self.clipboardChangeCount) {
        [pb clearContents];
    }
    self.statusLabel.stringValue = @"Clipboard cleared.";
    if (self.windowClosed) {
        [NSApp stop:nil];
        [NSApp terminate:nil];
    }
}

- (void)doneClicked:(id)sender {
    (void)sender;
    [self closeAndMaybeKeepAliveForClipboard];
}

- (void)autoCloseFired:(NSTimer *)timer {
    (void)timer;
    [self closeAndMaybeKeepAliveForClipboard];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self finishAfterWindowClose];
}

- (void)closeAndMaybeKeepAliveForClipboard {
    [self.autoCloseTimer invalidate];
    self.autoCloseTimer = nil;
    [self.panel orderOut:nil];
    [self finishAfterWindowClose];
}

- (void)finishAfterWindowClose {
    self.windowClosed = YES;
    self.secretValue = @"";
    self.secretField.stringValue = @"";
    if (!self.clipboardTimer) {
        [NSApp stop:nil];
        [NSApp terminate:nil];
    }
}

@end

static NSTextField *makeLabel(NSString *text, NSFont *font, NSColor *color) {
    NSTextField *label = [NSTextField labelWithString:(text ?: @"")];
    label.font = font;
    label.textColor = color;
    label.maximumNumberOfLines = 1;
    label.lineBreakMode = NSLineBreakByTruncatingTail;
    label.translatesAutoresizingMaskIntoConstraints = NO;
    return label;
}

static NSTextField *makeValueField(NSString *text, NSFont *font) {
    NSTextField *field = [[NSTextField alloc] initWithFrame:NSZeroRect];
    field.stringValue = text ?: @"";
    field.editable = NO;
    field.selectable = YES;
    field.bordered = YES;
    field.bezeled = YES;
    field.bezelStyle = NSTextFieldRoundedBezel;
    field.usesSingleLineMode = YES;
    field.lineBreakMode = NSLineBreakByTruncatingTail;
    field.font = font;
    field.translatesAutoresizingMaskIntoConstraints = NO;
    [field setContentHuggingPriority:NSLayoutPriorityDefaultLow
                      forOrientation:NSLayoutConstraintOrientationHorizontal];
    return field;
}

int32_t openpass_show_reveal_window(
    const char *name_cstr,
    const char *description_cstr,
    const char *username_cstr,
    const char *url_cstr,
    const char *secret_cstr
) {
    if (!name_cstr || !secret_cstr) {
        return -1;
    }
    (void)description_cstr;
    (void)url_cstr;
    @autoreleasepool {
        NSString *name = [NSString stringWithUTF8String:name_cstr] ?: @"Credential";
        NSString *username = username_cstr ? ([NSString stringWithUTF8String:username_cstr] ?: @"") : @"";
        NSString *secret = [NSString stringWithUTF8String:secret_cstr] ?: @"";
        BOOL hasUsername = username.length > 0;

        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];

        OpenPassRevealController *controller = [[OpenPassRevealController alloc] init];
        controller.secretValue = secret;
        controller.usernameValue = username;
        controller.revealed = NO;

        CGFloat width = 380.0;
        CGFloat height = hasUsername ? 172.0 : 138.0;
        CGFloat contentWidth = width - 36.0;

        NSPanel *panel = [[NSPanel alloc]
            initWithContentRect:NSMakeRect(0, 0, width, height)
                      styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                        backing:NSBackingStoreBuffered
                          defer:NO];
        panel.title = @"OpenPass";
        panel.level = NSFloatingWindowLevel;
        panel.hidesOnDeactivate = NO;
        panel.delegate = controller;
        panel.releasedWhenClosed = NO;
        panel.minSize = NSMakeSize(width, height);
        panel.maxSize = NSMakeSize(width, height);
        controller.panel = panel;

        NSView *content = panel.contentView;
        NSStackView *stack = [[NSStackView alloc] initWithFrame:NSZeroRect];
        stack.orientation = NSUserInterfaceLayoutOrientationVertical;
        stack.alignment = NSLayoutAttributeLeading;
        stack.spacing = 10.0;
        stack.distribution = NSStackViewDistributionEqualSpacing;
        stack.edgeInsets = NSEdgeInsetsMake(14, 18, 14, 18);
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [content addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [stack.topAnchor constraintEqualToAnchor:content.topAnchor],
            [stack.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
            [stack.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
            [stack.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        ]];

        NSTextField *titleLabel = makeLabel(
            name,
            [NSFont systemFontOfSize:15.0 weight:NSFontWeightSemibold],
            [NSColor labelColor]
        );
        titleLabel.preferredMaxLayoutWidth = 340.0;
        [stack addArrangedSubview:titleLabel];
        [titleLabel.widthAnchor constraintEqualToConstant:contentWidth].active = YES;

        if (hasUsername) {
            NSStackView *userRow = [[NSStackView alloc] initWithFrame:NSZeroRect];
            userRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
            userRow.alignment = NSLayoutAttributeCenterY;
            userRow.spacing = 8.0;
            userRow.translatesAutoresizingMaskIntoConstraints = NO;

            NSTextField *userField = makeValueField(username, [NSFont systemFontOfSize:12.5]);
            userField.textColor = [NSColor secondaryLabelColor];

            NSButton *copyUserBtn = [NSButton buttonWithTitle:@"Copy"
                                                       target:controller
                                                       action:@selector(copyUsername:)];
            copyUserBtn.bezelStyle = NSBezelStyleRounded;
            [copyUserBtn setContentHuggingPriority:NSLayoutPriorityDefaultHigh
                                    forOrientation:NSLayoutConstraintOrientationHorizontal];

            [userRow addArrangedSubview:userField];
            [userRow addArrangedSubview:copyUserBtn];
            [stack addArrangedSubview:userRow];
            [userRow.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
        }

        NSStackView *pwRow = [[NSStackView alloc] initWithFrame:NSZeroRect];
        pwRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
        pwRow.alignment = NSLayoutAttributeCenterY;
        pwRow.spacing = 8.0;
        pwRow.translatesAutoresizingMaskIntoConstraints = NO;

        NSTextField *pwField = makeValueField(
            kOpenPassMaskedSecret,
            [NSFont monospacedSystemFontOfSize:13.0 weight:NSFontWeightRegular]
        );
        controller.secretField = pwField;

        NSButton *toggleBtn = [NSButton buttonWithTitle:@"Show"
                                                 target:controller
                                                 action:@selector(toggleSecret:)];
        toggleBtn.bezelStyle = NSBezelStyleRounded;
        [toggleBtn setContentHuggingPriority:NSLayoutPriorityDefaultHigh
                              forOrientation:NSLayoutConstraintOrientationHorizontal];
        controller.toggleButton = toggleBtn;

        NSButton *copyBtn = [NSButton buttonWithTitle:@"Copy"
                                               target:controller
                                               action:@selector(copySecret:)];
        copyBtn.bezelStyle = NSBezelStyleRounded;
        copyBtn.keyEquivalent = @"c";
        copyBtn.keyEquivalentModifierMask = NSEventModifierFlagCommand;
        [copyBtn setContentHuggingPriority:NSLayoutPriorityDefaultHigh
                            forOrientation:NSLayoutConstraintOrientationHorizontal];

        [pwRow addArrangedSubview:pwField];
        [pwRow addArrangedSubview:toggleBtn];
        [pwRow addArrangedSubview:copyBtn];
        [stack addArrangedSubview:pwRow];
        [pwRow.widthAnchor constraintEqualToConstant:contentWidth].active = YES;

        NSTextField *statusLabel = makeLabel(
            @"Auto-closes in 90s.",
            [NSFont systemFontOfSize:11.0],
            [NSColor secondaryLabelColor]
        );
        statusLabel.preferredMaxLayoutWidth = 260.0;
        controller.statusLabel = statusLabel;

        NSView *horizontalSpacer = [[NSView alloc] initWithFrame:NSZeroRect];
        [horizontalSpacer setContentHuggingPriority:NSLayoutPriorityFittingSizeCompression
                                     forOrientation:NSLayoutConstraintOrientationHorizontal];
        [horizontalSpacer setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow
                                                   forOrientation:NSLayoutConstraintOrientationHorizontal];
        [horizontalSpacer.widthAnchor constraintGreaterThanOrEqualToConstant:0.0].active = YES;

        NSButton *doneBtn = [NSButton buttonWithTitle:@"Done"
                                               target:controller
                                               action:@selector(doneClicked:)];
        doneBtn.bezelStyle = NSBezelStyleRounded;
        doneBtn.keyEquivalent = @"\r";
        [doneBtn setContentHuggingPriority:NSLayoutPriorityDefaultHigh
                            forOrientation:NSLayoutConstraintOrientationHorizontal];

        NSStackView *bottomRow = [[NSStackView alloc] initWithFrame:NSZeroRect];
        bottomRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
        bottomRow.alignment = NSLayoutAttributeCenterY;
        bottomRow.spacing = 8.0;
        bottomRow.translatesAutoresizingMaskIntoConstraints = NO;
        [bottomRow addArrangedSubview:statusLabel];
        [bottomRow addArrangedSubview:horizontalSpacer];
        [bottomRow addArrangedSubview:doneBtn];
        [stack addArrangedSubview:bottomRow];
        [bottomRow.widthAnchor constraintEqualToConstant:contentWidth].active = YES;

        controller.autoCloseTimer = [NSTimer scheduledTimerWithTimeInterval:90.0
                                                                     target:controller
                                                                   selector:@selector(autoCloseFired:)
                                                                   userInfo:nil
                                                                    repeats:NO];

        [panel center];
        [panel makeKeyAndOrderFront:nil];
        [panel orderFrontRegardless];
        [app activate];
        [app run];
        return 0;
    }
}
