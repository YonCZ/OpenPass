# OpenPass extension popup

OpenPass is a local secret vault, coding-agent gateway, and browser autofill manager for developers accessing their own credentials through exact grants. At-rest vault data stays local. The product uses Mach XPC and stdio, never TCP listeners.

The browser flow has two user actions. Clicking the extension icon requests account candidates for the active tab's exact HTTPS origin. Selecting an account fills the top frame. Pages cannot request candidates or passwords, and OpenPass does not autofill on page load or into cross-origin iframes.

This implementation is development-only. Fixtures contain no real credentials. A production installation still needs a signed broker and native host, explicit user grants, browser host registration, and testing with those signed components.

## Popup direction

Use the existing OpenPass identity without a rebrand. The keyway and two-tone wordmark come from `brand/`. The popup uses Ink `#0B0E13`, Bone `#F1EBDF`, and Brass `#E0AC48` from the brand guide. Its 360-pixel layout has a compact brand header, the active origin, an account list, and one status area. Names and usernames stay readable with long text. There is no marketing, navigation, generated imagery, password display, or unrelated settings.
