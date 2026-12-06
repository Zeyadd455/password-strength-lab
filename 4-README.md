# Password Strength Lab

A single-page password strength estimator that runs entirely in the browser.
Type a password and it shows the estimated search space, which patterns make it
weak, how long it would survive offline cracking, and what the hash function
itself costs an attacker.

**Live demo:** https://zeyadd455.github.io/password-strength-lab/

## How it was made

Built with AI assistance and reviewed line by line by me: I wrote the scoring
model's design decisions, checked the pattern costs against known attacks, and
tested the estimates by hand on passwords whose answers I could verify.

## Why this exists

Most password meters count character classes and call it a day, so `P@ssw0rd1`
scores as "strong". Real attacks do not work that way: they try dictionaries,
leaked password lists, keyboard walks and dates first. This tool models that.

## How the estimate works

The core is a small dynamic program. For every substring it asks "what is the
cheapest way an attacker could guess this piece?" and then picks the cheapest
way to cover the whole password.

| Pattern | Cost model |
| --- | --- |
| Brute force | `pool ^ length`, where the pool is 26 / 52 / 62 / 95 depending on the character types used |
| Common password | rank in a leaked-password list × 8 |
| Dictionary word | rank in a frequency list × 10 × case variants × leetspeak factor |
| Repeat (`aaaa`) | pool × length |
| Sequence (`abcd`, `9876`) | 20 × length |
| Keyboard walk (`qwerty`, `1qaz2wsx`) | 40 × length |
| Date or year (`1990`, `01011990`) | the size of the plausible date space |

The total guess count is converted to bits (`log2`) and mapped to a score band:
under 28 bits very weak, 28–35 weak, 36–59 fair, 60–89 strong, 90+ very strong.

Then it divides the guess count by five attacker speeds, from a throttled online
login (100 tries per hour) to a rented GPU cluster (10^12 guesses per second), so
the same password shows very different numbers for a website login and a stolen
hash.

## Features

- Entropy estimate with a breakdown of which substrings were recognised as patterns
- Crack-time table across five attacker models
- Concrete weak-pattern list and a "what to do instead" list
- Passphrase generator using `crypto.getRandomValues`
- Local hash comparison: MD5 (implemented here), SHA-1 and SHA-256 via WebCrypto
- Bilingual interface, English and Arabic, with full RTL layout
- No dependencies, no build step, no backend, no network requests

## Running it

Open `index.html` in a browser. That is the whole install.

```bash
git clone https://github.com/Zeyadd455/password-strength-lab.git
cd password-strength-lab
python3 -m http.server 8000   # optional: WebCrypto and clipboard prefer http(s) over file://
```

## Privacy

There is no backend and the page makes no network requests. Nothing you type is
stored or transmitted; it lives in the tab's memory and disappears when the tab
closes. The hash demo runs locally through WebCrypto.

Do not paste a real password into a strength checker you do not control,
including this one if you got it from someone else.

## Known limits

- The wordlists are short samples, not the full collections an attacker uses, so
  a real dictionary attack would do better than this estimate on some inputs.
- Passwords built from personal information (names, dates, usernames) can only be
  judged if the tool knows that information. It does not, so it cannot.
- The estimate is a floor for a determined attacker, not a guarantee.

## Licence

MIT. See [LICENSE](LICENSE).
