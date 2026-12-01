# rosetta

**Encode, hash and decode in your browser. Nothing you paste leaves the page.**

A small, offline toolbox for the conversions you hit in security classes,
CTFs and everyday dev work. It's one static page with no dependencies, no
tracking and no server.

**Live demo:** `https://zetatg.github.io/rosetta/`

| Encode / Decode | Hash | JWT |
| --- | --- | --- |
| ![Encode](docs/encode.png) | ![Hash](docs/hash.png) | ![JWT](docs/jwt.png) |

## Tools

**Encode / Decode**, live as you type:
- Base64 and Base64URL: full Unicode; the decoder accepts either form, with
  or without padding or line breaks
- URL (percent) encoding
- Hex: accepts `0x`, spaces, colons and dashes
- Binary (8-bit groups)
- HTML entities: named, decimal and hex (`&lt;`, `&#65;`, `&#x1F44B;`)
- **Swap** moves the output back into the input and flips direction, for
  peeling apart layered encodings

**Hash**
- MD5, SHA-1, SHA-256, SHA-384 and SHA-512 at once
- Hash typed text or any **file**, for example to check a download against
  its published checksum
- **HMAC** (SHA-1/256/384/512) with your own key
- **Compare**: paste an expected hash and the matching row lights up green
- Uppercase toggle and one-click copy

**JWT**
- Decodes header and payload into readable JSON; a leading `Bearer ` is fine
- Shows `iat` / `nbf` / `exp` as local dates, with an expired / not-expired
  badge
- Flags unsigned `alg: none` tokens
- Doesn't verify the signature, and says so

## Privacy

Everything runs in your browser with the Web Crypto API (plus a small MD5
implementation, which Web Crypto lacks). There are no network requests
after the page loads, so it keeps working offline. That matters for JWTs
and API secrets, which you shouldn't paste into random websites.

## Run locally

```bash
git clone https://github.com/zetatg/rosetta.git
cd rosetta
python -m http.server 8000
```

then open <http://localhost:8000>. The page uses JavaScript modules, so
opening `index.html` directly won't work. Tabs can be linked directly:
`#hash`, `#jwt`.

## Project layout

| File | Purpose |
| --- | --- |
| `tools.js` | All encoders, decoders, hashes, HMAC and JWT parsing (pure functions, unit-tested) |
| `app.js` | Page behaviour |
| `index.html`, `style.css` | The page |
| `test/tools.test.js` | Tests, checked against Node's own `crypto` and `Buffer` |

## Tests

```bash
node --test
```

## A note on MD5 and SHA-1

Both are broken for security: collisions can be crafted on purpose. They're
included because checksums, legacy systems and coursework still use them.
Use SHA-256 or better for anything that matters.

## License

[MIT](LICENSE)
