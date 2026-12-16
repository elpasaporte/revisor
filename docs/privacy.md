# Privacy

revisor reads every password of a store. This page says how it keeps them safe while it works. The [README](../README.md) has the checks and the use.

- **revisor does no cryptography of its own.** It runs `gopass ls --flat` and `gopass show` for each entry, so decryption goes through gopass and your gpg-agent, as on the command line.
- **Secrets stay in byte slices and are cleared after use.** Each entry is read into a buffer that is wiped when it grows and when the entry has been checked. The strength library reads a view of those bytes, not a copy.
- **Reuse is found by hashes.** Passwords are compared by an HMAC under a random key that exists only for one run.
- **The breach lookup is k-anonymous.** Only the first 5 hex characters of each password's SHA-1 go to the [range API](https://haveibeenpwned.com/API/v3#PwnedPasswords), with the `Add-Padding` header so the size of the answer does not give away the prefix. The match is made on your computer. `--offline` skips the lookup.
- **The report has entry names only.** No password, hash or passkey is printed, in the table or in JSON.
