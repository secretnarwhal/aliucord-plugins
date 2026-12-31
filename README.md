# Aliucord plugins

## EncryptDMs

Encrypts messages with a shared key. Compatible with the EncryptDMs plugin in
[PrivateCord](https://github.com/secretnarwhal/PrivateCord).

### Setup

1. Copy `EncryptDMs.zip` to `Aliucord/plugins/` on the phone, then fully close and reopen Aliucord.
2. Open the DM and run `/encryptkey`. Enter the same key as on desktop, where it's set by right-clicking the
   DM and choosing "Set AES Secret Key".

Messages sent in that chat are now encrypted, and decrypted messages end with 🔒.

- `/encrypt` turns encryption on or off for the current chat. Encrypted messages stay readable.
- `/encryptkey remove:true` removes the key.

Use a long, random key and don't send it over Discord. The key derivation uses a fixed salt, so short keys can be guessed.

### Limitations

- **Don't reply from notifications.** Aliucord only starts plugins when the app is opened. If it isn't
  running, a notification reply is sent unencrypted.
- Attachments and forum posts can't be encrypted, so they are blocked while encryption is on.
  Encrypted attachments from desktop can't be opened.
- Threads don't inherit the key of their channel.
- "Copy text" copies the encrypted text.
- Keys are stored unencrypted in Aliucord's settings folder, which apps with access to all files can read.

## Building

Needs JDK 21 and the Android SDK.

```shell
./gradlew :plugins:EncryptDMs:testDebugUnitTest
./gradlew :plugins:EncryptDMs:make
```

The plugin is written to `plugins/EncryptDMs/build/outputs/EncryptDMs.zip`.
