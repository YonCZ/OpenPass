"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const DEFAULT_HOST_PATH = "/Applications/OpenPass.app/Contents/MacOS/VaultNativeHost";
const FIREFOX_DEV_ID = "openpass-unpacked-dev@openpass.local";

function chromiumID(publicKey) {
  const digest = crypto.createHash("sha256").update(publicKey).digest();
  return Array.from(digest.subarray(0, 16), function (byte) {
    return String.fromCharCode(97 + (byte >> 4)) + String.fromCharCode(97 + (byte & 15));
  }).join("");
}

function publicKeyBytes(privateKey) {
  const publicKey = crypto.createPublicKey(privateKey);
  const details = publicKey.asymmetricKeyDetails;
  if (publicKey.asymmetricKeyType !== "rsa" || !details || details.modulusLength < 2048) {
    throw new Error("The unpacked development key must be RSA with at least 2048 bits");
  }
  return publicKey.export({ type: "spki", format: "der" });
}

function loadOrCreatePublicKey(keyPath) {
  fs.mkdirSync(path.dirname(keyPath), { recursive: true, mode: 0o700 });
  if (fs.existsSync(keyPath)) return publicKeyBytes(fs.readFileSync(keyPath));
  const pair = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicExponent: 0x10001,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
  try {
    fs.writeFileSync(keyPath, pair.privateKey, { mode: 0o600, flag: "wx" });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    return publicKeyBytes(fs.readFileSync(keyPath));
  }
  return pair.publicKey;
}

function writeJSON(filename, value) {
  fs.writeFileSync(filename, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
}

function prepareUnpackedDev(options = {}) {
  const sourceRoot = path.resolve(__dirname, "..", "extension");
  const outputRoot = path.resolve(options.outputRoot || path.join(__dirname, ".unpacked-dev"));
  const keyPath = path.resolve(options.keyPath || process.env.OPENPASS_UNPACKED_DEV_KEY ||
    path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"),
      "openpass", "unpacked-dev", "chromium-private-key.pem"));
  const requestedHostPath = options.hostPath || process.env.OPENPASS_NATIVE_HOST || DEFAULT_HOST_PATH;
  if (!path.isAbsolute(requestedHostPath)) throw new Error("OPENPASS_NATIVE_HOST must be an absolute path");
  const hostPath = path.resolve(requestedHostPath);

  const publicKey = loadOrCreatePublicKey(keyPath);
  const extensionID = chromiumID(publicKey);
  const extensionRoot = path.join(outputRoot, "extension");
  fs.rmSync(extensionRoot, { recursive: true, force: true });
  fs.mkdirSync(extensionRoot, { recursive: true, mode: 0o700 });
  for (const filename of ["content.js", "popup.css", "popup.html", "popup.js", "service-worker.js"]) {
    fs.copyFileSync(path.join(sourceRoot, filename), path.join(extensionRoot, filename));
  }
  fs.cpSync(path.join(sourceRoot, "assets"), path.join(extensionRoot, "assets"), { recursive: true });

  const manifest = JSON.parse(fs.readFileSync(path.join(sourceRoot, "manifest.json"), "utf8"));
  manifest.key = Buffer.from(publicKey).toString("base64");
  manifest.browser_specific_settings = {
    gecko: { id: FIREFOX_DEV_ID, strict_min_version: "128.0" }
  };
  writeJSON(path.join(extensionRoot, "manifest.json"), manifest);

  const chromium = JSON.parse(fs.readFileSync(path.join(__dirname, "com.openpass.native.chromium.json"), "utf8"));
  chromium.path = hostPath;
  chromium.allowed_origins = ["chrome-extension://" + extensionID + "/"];
  writeJSON(path.join(outputRoot, "com.openpass.native.chromium.json"), chromium);

  const firefox = JSON.parse(fs.readFileSync(path.join(__dirname, "com.openpass.native.firefox.json"), "utf8"));
  firefox.path = hostPath;
  firefox.allowed_extensions = [FIREFOX_DEV_ID];
  writeJSON(path.join(outputRoot, "com.openpass.native.firefox.json"), firefox);

  return { extensionID, extensionRoot, firefoxID: FIREFOX_DEV_ID, keyPath, outputRoot };
}

if (require.main === module) {
  const result = prepareUnpackedDev();
  process.stdout.write("Load " + result.extensionRoot + " as the unpacked extension.\n");
  process.stdout.write("Chromium ID: " + result.extensionID + "\n");
  process.stdout.write("Host manifest overrides: " + result.outputRoot + "\n");
}

module.exports = { chromiumID, prepareUnpackedDev };
