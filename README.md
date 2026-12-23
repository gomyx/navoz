# navoz

Small Python command that creates and verifies signed JWT login tokens using a shared HMAC key.

navoz - create and check signed login tokens, in Python

## Motivation

It is easy to assume this is solved. A JSON Web Token is a compact string with a header, a set of claims and a signature, commonly used to keep a user logged in. The claims are only encoded, so anyone can read them; the signature is what stops changes. Mistakes happen in verification: trusting the algorithm named in the token, forgetting to check expiry or audience, comparing signatures carelessly, or using a short guessable key. When testing an API, people often paste tokens into websites to decode or mint them, which exposes real credentials, or they write a throwaway script that skips several of these checks.

## Running it

```sh
python3 logintoken.py sign --sub user42 --ttl 15m
```

It takes claims or a token plus a key from an environment variable, and prints a signed token or the verified claims.

## What it catches

- Rejects tokens whose header algorithm differs from the one you expect, including unsigned alg none tokens.
- Signatures are compared in constant time, so response timing does not reveal how much matched.
- Checks the expiry, not-before and audience claims, with an optional leeway for clock differences.
- Refuses to sign or verify with a key shorter than the chosen hash function's output.

## Getting it

```sh
git clone https://github.com/gomyx/navoz
```

Single file, standard library only. Works on Python 3.10 or newer.

## Flags

| Option | Effect |
|---|---|
| `--claims JSON` | claims to sign |
| `--sub` | subject |
| `--aud` | audience to set or require |
| `--ttl` | lifetime such as 15m |
| `--leeway` | tolerated clock difference in seconds |
| `--alg` | HS256, HS384 or HS512 |
| `--key-env` | environment variable holding the key |

## Known gaps

- Only HMAC algorithms are supported and there is no revocation.
- Signed tokens without an exp claim are accepted.

## Helping out

If it mis-reports something, attach the input; that is all I need.

## Sample output

```
{"exp": 1798025968, "iat": 1798025068, "sub": "user42"}
rejected: bad signature
```

## Tests

The sample input is the fixture, with an expected report under tests/; the runner diffs them exactly. A fixed bug gets a new fixture.

## Choices made

Output is ordered and reproducible.

## Questions

**Why one file?**
So it can be vendored into a repo and reviewed in a few minutes.

**Why not use a bigger library?**
Use one if you already depend on it. This is for scripts and CI jobs where a single file is easier to audit.

**Does it work in pipelines?**
That is the main use. Check the exit code, or parse the output.

## History

- v0.1.0: initial release.

## Scope

navoz only handles this one job. Anything outside that, such as converting formats or fixing unrelated problems, is left to other tools so the output stays small and predictable.
