# File Uploads

ferrixd can host files your users share — images, documents and voice
messages — so web and mobile clients don't depend on third-party pastebins.
It implements [`soju.im/FILEHOST`](https://soju.im/filehost), which clients
such as gamja, Goguma and senpai already understand.

By default every upload is **end-to-end encrypted** in the uploader's
browser and the upload store only ever holds ciphertext — see
[End-to-end encryption](#end-to-end-encryption). Clients that upload plain
files, which includes most IRC clients today, need
`encryption = "optional"`.

## Enabling it

Uploads are served by the built-in HTTP(S) server, `[web]`:

```toml
[web]
bind = "0.0.0.0:8443"
# tls = true                         # default: HTTPS with the [tls] certificate
# public_url = "https://chat.example.org"   # when behind a reverse proxy

[filehost]
enabled = true
max_bytes = 26214400                 # 25 MiB per file
quota_bytes = 524288000              # 500 MiB per account (0 = unlimited)
uploads_per_hour = 60
retention_days = 30                  # 0 = keep forever
voice_max_secs = 300                 # longest Ogg/Opus voice message
encryption = "required"              # default: end-to-end encrypted only
# allowed_types = ["image/*", "audio/ogg", "application/pdf"]

[filehost.storage]
kind = "local"
path = "/var/lib/ferrixd/uploads"
```

The `[web]` listener uses the same certificate as the IRC TLS listeners
(including automatic reloads and ACME). Plain HTTP (`tls = false`) is only
accepted on a loopback address, for a TLS-terminating reverse proxy in
front; set `public_url` to the address clients use.

Connected clients see the upload endpoint in `ISUPPORT`:

```
:irc.example.org 005 alice … soju.im/FILEHOST=https://chat.example.org/upload :are supported by this server
```

## The protocol

| Request | Result |
| --- | --- |
| `POST /upload` with `Authorization: Basic <account:password>` (or `Bearer <token>`, see below), `Content-Type` (`application/vnd.ferrix.encrypted` unless `encryption = "optional"`, see [below](#end-to-end-encryption)) and optionally `Content-Disposition: attachment; filename="…"` | `201 Created`, `Location: <file URL>` (also the body) |
| `HEAD` / `OPTIONS /upload` | `Accept-Post` lists the accepted types; CORS preflight for browser clients |
| `GET /files/<id>/<name>` | the file — no authentication, the random id is the capability |
| `DELETE /files/<id>` (Basic or Bearer auth) | `204` — owners can delete their uploads |

With `encryption = "optional"`, a plain upload:

```sh
curl -u alice:secret -H 'Content-Type: image/png' \
     -H 'Content-Disposition: attachment; filename="cat.png"' \
     --data-binary @cat.png https://chat.example.org/upload
```

A session that logged in without a password — with a
[passkey](/guide/accounts#passkeys-webauthn) or a client certificate — has
no password to send. It asks the server for a bearer token over IRC with
[`ACCOUNT TOKEN`](/guide/accounts#upload-tokens-account-token) and sends
`Authorization: Bearer <token>` instead. A token is valid for 12 hours on
the server that issued it (tokens live in memory: a restart revokes them),
and dropping the account revokes it at once. Failed bearer attempts count
towards the same per-IP lockout as failed passwords.

Errors: `400` (declared as encrypted but not the container format), `401` (credentials; ten failures per IP within ten minutes lock the
IP out for the rest of the window), `411` (chunked uploads — send a
`Content-Length`), `413` (too large, over quota, or a voice message that is
too long / not Ogg), `415` (a plain file while encryption is required, or
type not allowed), `429` (upload rate), `503`
(storage failure).

## End-to-end encryption

Uploads are **end-to-end encrypted by default**, and the server works on
the zero-knowledge principle: it never sees what it stores.

```toml
[filehost]
encryption = "required"    # default; "optional" also accepts plain files
```

How it works (the first-party web client does all of this automatically,
for attachments, voice messages and avatars):

1. The browser draws a fresh random 256-bit key for every file and
   encrypts it with **AES-256-GCM**. The real file name, type and size are
   encrypted together with the content, and the plaintext is padded
   ([Padmé](https://petsymposium.org/popets/2019/popets-2019-0056.pdf), at
   most ~12 %): this hides the exact size, but the approximate size
   stays visible to the server.
2. It uploads the result as `Content-Type: application/vnd.ferrix.encrypted`
   — the container `"FXE1" ‖ IV (12 bytes) ‖ ciphertext ‖ GCM tag`, with
   the magic authenticated as additional data.
3. The server checks only the framing, applies size, quota, rate and
   retention limits, and stores the bytes under the neutral name
   `encrypted` (any name the client sent is discarded).
4. The client shares the link with the key in its **fragment**:

   ```
   https://chat.example.org/files/<id>/encrypted#fxe1.i.<key>
   ```

   Browsers never send the part after `#` to a server. `i`/`a`/`v`/`f`
   tells clients whether to lay out an image, audio, video or file preview
   before decrypting.

What the upload store — its storage (local disk or S3 bucket), the upload
index and their backups — holds is therefore only ciphertext plus the
owner, the padded size and the upload time: never a key, a file name, a
type or content. A leaked bucket, disk or uploads backup reveals nothing
about the encrypted files. The keys are where the links are: in messages
(and so in message history) and, for avatars, in the account profile
(`METADATA`), which the server persists — see *What it does not hide*.

The server checks only the container's framing (the `FXE1` prefix and a
minimum length); it cannot verify that the bytes after it really are
encrypted. The web client always encrypts; a third-party client sending
this content type is trusted to do the same.

**Opening links elsewhere.** A browser tab that navigates to an encrypted
link (`Sec-Fetch-Dest: document`) is served the web client's `view.html`,
which reads the key from the fragment, fetches the ciphertext and decrypts
it locally — so people on other IRC clients can open the files too. Every
other request (`fetch`, `curl`, bots) gets the opaque container. The viewer
needs the web client to be served (`[web] client = true`) from a bundle of
the same release, which contains `view.html` — see
[Web Client](/guide/web-client); otherwise a browser tab downloads the
ciphertext as `encrypted.fxe`.

**What it does not hide.** The link — key included — is part of the chat
message that carries it, so anyone who can read that message can open the
file. Messages pass through the IRC server like any other; for content
that must stay hidden from the server operator too, send the link in an
end-to-end encrypted message (`ferrix.chat/e2ee`, with a client that
supports it — the web client does not encrypt text messages yet). Links
in channel history stay openable for as long as the file is retained. An
avatar's link, key included, is stored in the account profile, so the
server operator can open avatars (they are public anyway). The server
also knows who uploaded how much, and when.

**Browser requirements.** Encryption uses the browser's Web Crypto API,
which needs a secure context: serve `[web]` over HTTPS (or reach it on
`localhost`). Without it the web client refuses to upload rather than
fall back to a plain upload.

**Trade-offs.** The server cannot check what it cannot read:
`allowed_types` and `voice_max_secs` apply only to plain uploads (the web
client caps voice recordings itself); `max_bytes` counts the padded
ciphertext. The web client uploads and opens encrypted files of at most
128 MiB (a link in a message is fetched without a click, so it never
reads more), even if `max_bytes` allows more. Clients that do not implement the format — most IRC clients
today — cannot upload while `encryption = "required"` (they get `415`);
`encryption = "optional"` accepts their plain files as before. Clients can
tell from `ISUPPORT ferrix.chat/FILEHOST-E2EE=required|optional` and from
`Accept-Post`, which lists only `application/vnd.ferrix.encrypted` when
encryption is required.

### Implementing the format {#encrypted-upload-format}

For client developers — version 1 (`FXE1`), as implemented in the web
client's `web/src/filecrypt.ts`:

| Step | Detail |
| --- | --- |
| Key | 32 random bytes from a CSPRNG, new for every file; written as unpadded base64url (43 characters) |
| Header | UTF-8 JSON `{"n": <file name>, "t": <MIME type>, "s": <content length>}`, at most 4096 bytes |
| Plaintext | `u32 big-endian header length ‖ header ‖ content ‖ zero bytes`, padded to `padme(4 + header + content)` |
| Padmé | for `L ≥ 2`: `E = ⌊log2 L⌋`, `S = ⌊log2 E⌋ + 1`, round `L` up to a multiple of `2^(E − S)` |
| Cipher | AES-256-GCM, random 12-byte IV, 128-bit tag, additional data = the 4 bytes `FXE1` |
| Upload | body `FXE1 ‖ IV ‖ ciphertext ‖ tag`, `Content-Type: application/vnd.ferrix.encrypted`, no `Content-Disposition` needed (it is ignored) |
| Link | the returned `Location` + `#fxe1.<kind>.<key>`, kind `i` (raster image: PNG, JPEG, GIF, WebP, AVIF), `a` (audio), `v` (video) or `f` (anything else) |

To open a link: fetch the URL without the fragment, check the magic,
decrypt (a failed tag means a wrong key or tampering — show nothing),
read the header and take exactly `s` content bytes after it. Treat the
decrypted name and type as untrusted input: sanitise the name, and never
render a decrypted file as a document in your own origin — the web client
shows only raster images, audio and video inline and saves everything
else.

## Safety

- Uploads are end-to-end encrypted by default (above). A decrypted file is
  only ever shown inline as a raster image, audio or video; everything
  else — HTML and SVG included — is offered as a download, so decrypted
  content can never run script in your server's origin either.
- Plain uploads (`encryption = "optional"`) must have a type on
  `allowed_types`; HTML and SVG are not in the default list.
- Downloads carry `X-Content-Type-Options: nosniff` and a sandboxing
  `Content-Security-Policy`. Encrypted files are always served as an
  opaque attachment; plain ones are shown inline only for images, audio,
  video, PDF and plain text — everything else downloads as an attachment.
  An uploaded file can never run script in your server's origin.
- File names are sanitised (no paths, quotes or control characters).
- Voice messages (`audio/ogg`, `audio/opus`) are checked against
  `voice_max_secs` by reading the Ogg stream's final granule position.
- Expired files are purged hourly; dropping an account deletes its uploads.

## S3-compatible storage

Any S3-compatible object store works — AWS S3, MinIO, Garage, Cloudflare R2,
Backblaze B2 …:

```toml
[filehost]
enabled = true
index = "/var/lib/ferrixd/uploads.db"   # required with S3

[filehost.storage]
kind = "s3"
endpoint = "https://s3.eu-central-1.amazonaws.com"
region = "eu-central-1"
bucket = "chat-uploads"
access_key_env = "FERRIXD_S3_ACCESS_KEY"
secret_key_env = "FERRIXD_S3_SECRET_KEY"
# path_style = true     # <endpoint>/<bucket>/… (default); false for <bucket>.<host>
# prefix = "uploads"
```

Credentials are read from the named environment variables. ferrixd signs
requests with AWS Signature V4 and proxies downloads, so the bucket can stay
private. With encryption (the default) the bucket only ever holds
ciphertext. The SQLite `index` records owner, name, type, size and upload
time for quotas and retention — for encrypted uploads the neutral name
`encrypted`, the type `application/vnd.ferrix.encrypted` and the padded
size.
