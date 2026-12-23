# tedaz

Small JavaScript command that hashes and verifies passwords with scrypt, using the crypto module built into Node.

tedaz - hash and verify passwords in javascript, in JavaScript

## Motivation

It is easy to assume this is solved. Passwords should never be stored as written, or as a quick hash such as SHA-256, because attackers who steal the table can guess enormous numbers of candidates. Password hashing uses a deliberately slow, memory-hungry function such as scrypt, with a random salt per user and cost settings that can be raised over time. Getting the details right is where code goes wrong: reused salts, parameters not saved with the hash, early-exit comparisons, or passwords passed on the command line where other users can see them. A stored format also needs to be read back reliably years later.

## Running it

```sh
echo 'correct horse' | node pwhash.mjs hash
```

It reads a password from standard input and prints a hash string, or checks it against a stored hash.

## What it catches

- Generates a new random salt for every hash, so identical passwords produce different strings.
- Stores the scrypt cost settings inside the hash and notes when an old one needs rehashing.
- Verification compares derived keys in constant time, and passwords never appear in command arguments.
- Rejects empty passwords, passwords over 1024 bytes and cost parameters outside safe ranges.

## Getting it

```sh
git clone https://github.com/fehoz/tedaz
```

Single file, standard library only. Works on Node 20 or newer.

## Flags

| Option | Effect |
|---|---|
| `hash` | hash the password from stdin |
| `verify HASH` | check the password from stdin |
| `--ln=N` | scrypt cost for hash |

## Known gaps

- There is no rate limiting or password policy.
- Typed input is shown on screen.

## Helping out

If it mis-reports something, attach the input; that is all I need.

## Sample output

```
$scrypt$ln=17,r=8,p=1$2w5C+290DRBEwm63pZG5+Q$QQpldNWpwWaOhi0VFJR1lB9KLMyUcPPo9+/b+ltKV6U
match
no match
```

## Choices made

Flags only, no config file. One file, one job.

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

tedaz only handles this one job. Anything outside that, such as converting formats or fixing unrelated problems, is left to other tools so the output stays small and predictable.

## Status

Small and finished on purpose. Changes are made when an input shows a real problem.

## Reading the code

Start at the bottom of `pwhash.mjs`, where the options are read, then follow the calls upward. Names are plain and there is no hidden state.
