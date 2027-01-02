# Aliucord plugins

## SecureChats

End-to-end encrypted DMs and group DMs without a shared password. Compatible with the SecureChats plugins in
[PrivateCord](https://github.com/secretnarwhal/PrivateCord). Needs Android 6 or newer.

### Setup

1. Copy `SecureChats.zip` to `Aliucord/plugins/` on the phone, then fully close and reopen Aliucord. If EncryptDMs is
   installed too, update it to 1.1.0 or newer at the same time.
2. Open the DM, tap the shield at the top and press "Start secure chat". It continues by itself once the other
   person is online.
3. Compare the code with the other person in a call or in person, then press "The codes are the same".

Text and files are now encrypted. If nothing can be encrypted, nothing is sent and a message says why.
Everybody in a chat needs version 1.2.3 or newer, because older ones can't read everything that this one sends.

- In a group, one person presses "Encrypt this group". Everybody else who has SecureChats asks to join by themselves, now or
  later, and anybody who is in can let them in. Nobody has to be online at the same time.
- People without SecureChats see a phrase like "Encrypted message". "What others see" in the menu changes it. Long messages
  don't fit in there, so others see random letters that start with a dot.
- The shield opens the menu of the chat, and so does `/secure`. Its bubble shows how many people want to join, or a "!" if
  something changed and you have to check it. Messages may be refused until you do.
- "Turn encryption off here" in the menu makes a chat normal again.
- Linking with a computer and backups are in the settings of the plugin.

Keys are stored encrypted with the Android Keystore. They are gone if Discord is uninstalled, so save a backup.

### Limitations

- Names, times, reactions and stickers aren't encrypted.
- Links only have previews from well-known sites, because the phone loads them itself and the site sees its IP address.
  The settings can allow every site.
- **Don't reply from notifications.** They show the encrypted text. The reply button is removed for secure chats, but it can
  come back when Android starts Discord without Aliucord, and then a reply is sent unencrypted.
- Encrypted messages can't be found with the search.
- Plugins that send messages with requests of their own can send unencrypted messages.

With EncryptDMs, SecureChats decides first: a password is only used in chats that aren't secure.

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
./gradlew testDebugUnitTest
./gradlew :plugins:SecureChats:make :plugins:EncryptDMs:make
```

The plugins are written to `plugins/<name>/build/outputs/<name>.zip`.

SecureChats includes a part of [Bouncy Castle](https://www.bouncycastle.org/), which has the
[Bouncy Castle Licence](https://www.bouncycastle.org/licence.html).
