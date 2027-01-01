# llm-secret-triage

Secret scanners flag anything shaped like a credential. A live AWS key comes out
next to commit SHAs, documentation examples and test fixtures, and from the value
alone they look the same.

This repository contains:

- `secret-triage ui`: an application served on your own machine, in English or
  French: sources saved once and scanned on demand, an overview, every finding
  with a model's opinion and a status that follows it from scan to scan, an
  export of what to fix, and the documentation;
- the same steps on the command line: `scan`, `review`, `triage`. Every file is
  read, inside Word, Excel, PowerPoint, PDF, Outlook and zip files too, old Office
  formats included;
- a generator for a labelled synthetic corpus of such findings, reproducible
  from a seed;
- a wide net: every word shaped like a password is a finding, label or not;
- what needs no model settled without one: a key in its provider's format, a
  company's own formats;
- a deterministic prefilter that drops the findings which cannot be a
  credential, reading the value alone, and a command that measures what it drops;
- a triage layer: a model reads each remaining finding in its context and says
  whether it is a real secret, its precision and recall measured against the
  scanner alone.

## Install

The same three commands on Windows, macOS and Linux.

**1. uv**, which installs the tool and the Python it needs (3.10 or later):

```bash
# macOS, Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
```

```powershell
# Windows, in PowerShell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

**2. The tool:**

```bash
uv tool install git+https://github.com/Youcefffj/llm-secret-triage
```

`uv tool upgrade llm-secret-triage` updates it later.

**3. Betterleaks**, the scanner underneath (by the author of gitleaks, which it replaces):

```bash
$ secret-triage setup
fetching betterleaks 1.10.1 for darwin/arm64...
checked against its pinned SHA-256, installed: ~/Library/Application Support/secret-triage/bin/betterleaks
ok  betterleaks   1.10.1 (~/Library/Application Support/secret-triage/bin/betterleaks)
ok  data          ~/Library/Application Support/secret-triage
ok  model-server  google/gemma-4-12b-qat
ok  model         google/gemma-4-12b-qat
ok  claude        ~/.local/bin/claude
ok  codex         ~/.local/bin/codex

ready. data folder: ~/Library/Application Support/secret-triage
```

`setup` downloads betterleaks from its official GitHub release, and installs it only
if the archive matches the SHA-256 pinned in the code. Then it checks the rest;
`secret-triage doctor` runs the same checks at any time. Only betterleaks and the
data folder are required. A model is needed to triage, and only to triage:

- **a local model**: [LM Studio](https://lmstudio.ai) with its server started
  (`lms server start`, http://localhost:1234/v1, the default), Ollama or
  llama.cpp. The pipeline is built and measured with Gemma 4 12B QAT;
- **an API with its key**: any API speaking OpenAI's chat API (OpenAI, Mistral,
  Gemini, OpenRouter, Groq, a company gateway such as LiteLLM), or Anthropic's;
- **or a subscription**: the `claude` or `codex` CLI, logged in.

The application opens on a setup the first time: the checks of this machine,
then who sorts the findings and what it may see of them. Keys go to the
system's keychain, never to a file.

Three Python dependencies: [pypdf](https://pypi.org/project/pypdf/) for PDFs,
[smbprotocol](https://pypi.org/project/smbprotocol/) to read SMB shares without
mounting them, and [keyring](https://pypi.org/project/keyring/) to keep their
passwords in the system's keychain. Everything else is the standard library.

## The web interface

```bash
$ secret-triage ui
secret-triage is open at http://127.0.0.1:53712/?token=…
only this machine can reach it. Ctrl-C stops it.
```

The browser opens on the application, in English or French (a switch in the
header), light or dark. Seven tabs:

| Tab | What it does |
|---|---|
| **Overview** | what is waiting (new findings to decide on, confirmed secrets to fix), the findings by status, each source with its last scan, what is left to handle and its files not read |
| **Verify** | one value at a time, shown in clear, those called secrets first: *real password*, *sensitive* (not a password, but data that has no business there) or *false positive*, a key each, and the next one comes up. An answer holds for every file the value is in; the last one can be taken back. A second tab holds what the model turned down, to check it |
| **Findings** | every finding of every place's latest scan, open or closed: search, filter by status, source, type and the model's verdict, select several and mark them. Each finding has its own page: its context, the model's reason, a note, and its status: *new*, *confirmed*, *sensitive*, *false positive*, *fixed*, *risk accepted*. Export the list as a CSV that opens in Excel as it is, values masked |
| **Sources** | the places scanned again and again, saved once: a folder, a Windows share (`\\server\share`), an SMB share read over the network with an account from any system, an archive or export (OneDrive, SharePoint, Google Drive), a Confluence (Cloud or Data Center: pages, blog posts, comments, attachments, and the lines page history still keeps), a Git repository on any host or every repository of a Bitbucket (every commit of every branch), a SharePoint site, a Teams team's files or a OneDrive (through Microsoft Graph, as an application registered in Entra ID). Test the connection, *Scan now*; or scan a place once |
| **History** | every scan: duration, files read, files not read and why, the triage run on it |
| **Settings** | the AI model (the local model servers found on the machine, LM Studio, Ollama, llama.cpp, or Claude Code, Codex: test one on a made-up finding, pick the default), what `doctor` checks, language and theme, the data folder |
| **Help** | getting started, connecting each kind of source on Windows, macOS and Linux, choosing a model, reviewing and fixing, how it works, security, the command line, questions |

A status is kept by the finding's file and value: scan the place again, every
decision stays, and only what is new shows up as *new*. Scans and triage runs go
on in the background; the page shows how far they got.

The page shows raw secrets, so it is kept to this machine:

- the server listens on 127.0.0.1 only, never on the network;
- every request carries the token printed at start-up: another account on the
  machine, or another web page open in the same browser, doesn't have it;
- a request naming another host is refused, so a hostile web page can't reach it
  by pointing its own domain at 127.0.0.1;
- values are masked on screen, every value of the list, until *Show the values*
  is ticked.

On a server with no screen, start it there with a fixed port and reach it through
SSH:

```bash
server$ secret-triage ui --port 8765 --no-browser
laptop$ ssh -L 8765:127.0.0.1:8765 you@server   # then open the printed address
```

## Where the data goes

Scans, triage runs and corpora hold raw values. They are written to a folder of
the user's own, readable by that account only, never to the current folder:

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\secret-triage` |
| macOS | `~/Library/Application Support/secret-triage` |
| Linux | `~/.local/share/secret-triage` (or `$XDG_DATA_HOME`) |

`SECRET_TRIAGE_DATA_DIR` puts it elsewhere. Inside: `scans/`, `runs/`, `corpus/`,
and `bin/` for betterleaks.

## Scan a folder, on the command line

```bash
$ secret-triage scan share
scanning share...
5 files read, 2 not read
6 findings
      1  confirmed without a model (known format)
      4  for the model
      1  dropped (placeholder_token)
not read
      1  binary
      1  encrypted
  list: ~/Library/Application Support/secret-triage/scans/share-20261013-232532-unread.txt
~/Library/Application Support/secret-triage/scans/share-20261013-232532.jsonl
```

Every file is opened once: its text is extracted, scanned, and let go. Nothing
of it is kept but its findings.

| Files | Read |
|---|---|
| any text: `.txt` `.ps1` `.sh` `.ini` `.env` `.config` `.json` `.xml` `.html`… | as is, UTF-8, UTF-16 or Windows' cp1252 |
| Word, Excel, PowerPoint (`.docx` `.xlsx` `.pptx`, macro and template variants) | body, headers, footers, comments, notes, and text deleted with track changes on |
| Word, Excel, PowerPoint 97-2003 (`.doc` `.xls` `.ppt`) | text, every cell, every slide, without Office installed |
| Outlook messages (`.msg`) | subject, body, recipients |
| OpenDocument (`.odt` `.ods` `.odp`) | body |
| PDF | its text layer |
| CSV, TSV | as a table |
| `.zip` | like a folder, zips inside it included |

A table (Word, Excel, OpenDocument, CSV) comes out row by row, then each row
again cell by cell under its column name: a password in a column headed
*Mot de passe* reads `Mot de passe: …`, like one written by hand.

Betterleaks runs over that text with its own rules, which know some 200 key
formats, plus five of this tool's:

- a password next to its label (`password=`, `pwd:`, `mot de passe :`,
  `Mot de passe du réseau invité :`, `Password | …` in a table, Word's `« … »`
  and `“…”` quotes left out), said in a sentence (`le mot de passe provisoire
  est …`, `the NAS password is …`, when the value holds a digit or a symbol), or
  inside a URL (`postgres://user:…@host`);
- the wide net: every word shaped like a password, label or not (letters with
  digits, 8 characters on, or with a symbol, 6 on), so a password in a table
  without its label (`Gmail  jean  Soleil2024`) is seen too. Hex strings and
  UUIDs, numbers (`1.43e+03`), paths, web and e-mail addresses and file names
  are left out. A file where it finds more than 200 values is data (figures,
  codes, ids): there the wide net is left out, and the other rules stay;
- among those words, a very random one is a *random string*: under 1.5
  characters per token of GPT-4's tokenizer (a word gives 3 to 4), high entropy,
  and lower case, upper case, digit and symbol all there. The model decides it
  too: it is a real key or password 74 % of the time on the labelled corpus, but
  3 times in 79 in real documents, where link tokens and encoded data look the
  same.

The prefilter then sets aside what cannot be a secret, `changeme` here, and
what can be settled without a model is:

| Found | Becomes | Right, on the labelled corpus |
|---|---|---|
| a key in its provider's own format | a secret, *known format* | 84 %: the rest are retired keys still quoted in a changelog |
| a value of a house format | what the company said | |
| anything else: a generic rule, the wide net, a random string, a password beside its label | left to the model | |

A password beside its label was settled too until it was measured on real code:
right 89 times in 223 in CredData, where `password = os.getenv(...)` and test
values sit next to the word.

Entropy and tokens can't set a word aside as surely not a password: on 7,224
common human passwords, any threshold that saves model calls loses 13 % to 99 %
of them (`Soleil2024` reads like a word).

Each finding keeps the 100 characters before and after the value; in a
document, its line number is the one in the extracted text.

**House formats.** In the application's Settings, a company lists the shapes of
value it knows, each a regular expression the whole value must match: set aside
(staff ids, references, its own hashes) or confirmed (its internal token
formats). They apply to every finding, current ones included, and the page says
how many each one settles. They are kept in `formats.json` in the data folder.

What could not be read is listed with the reason in `…-unread.txt`, next to the
scan, so it can be opened by hand: Office files saved with a password,
encrypted PDFs and zip entries, PDFs without a text layer
(scans), files over 50 MB, damaged files, files the account may not open, and
binaries.

The scan file holds the raw values: it stays in the data folder. The text goes
to betterleaks through a private temporary folder, deleted after each batch.

```bash
$ secret-triage review ~/Library/Application\ Support/secret-triage/scans/share-20261013-232532.jsonl
...
[2/4] share/compta/comptes.xlsx:5  (password-assignment)
       Mot de passe
  >>  intranet | admin | Soleil2024!
      Application: intranet
      Identifiant: admin
  >>  Mot de passe: Soleil2024!
real secret? [y]es [n]o [?] not sure [q]uit: y
...
3 real, 1 not real, 0 still to review
to fix:
  share/archives.zip/migration/notes.txt:1  (url-credentials)
  share/compta/comptes.xlsx:5  (password-assignment)
  share/it/procedure-2009.doc:3  (password-assignment)
```

Every answer is written to the scan file at once: `q` or Ctrl-C stops, and the
next `review` picks up where it left off. `--audit-dropped N` mixes in, unmarked,
N findings the prefilter set aside; the summary then says how many of them were
real secrets.

## Synthetic corpus

```bash
$ secret-triage corpus --seed 42 --count 400
400 candidates, seed 42
  secret        120  (30.0%)
  not_secret    280  (70.0%)
    hard        140  (50.0% of false positives)
    medium       56  (20.0% of false positives)
    easy         84  (30.0% of false positives)
~/Library/Application Support/secret-triage/corpus/synthetic-42-400.jsonl
```

Same seed, same bytes: a test pins the SHA-256 of the seed-42 corpus, so the
corpus is regenerated rather than shipped. The file lands in the data folder,
outside the repository.

Each line is one candidate: where it was found, the value, the few lines around
it, and the true label (abridged here, the real record has 13 fields).

```json
{"id": "a3b99ce2e3a9ea3c", "path": ".env.production", "line": 20,
 "rule": "db-password", "match": "dwQ0FIunWe8Cz6SNDCdyZQ",
 "context": "NODE_ENV=production\nPOSTGRES_PASSWORD=dwQ0FIunWe8Cz6SNDCdyZQ\nLOG_LEVEL=info",
 "match_masked": "dwQ*****************ZQ", "match_sha256": "2d685c95...",
 "label": "secret", "difficulty": null}
```

30% real credentials: the shape of the real thing, random contents, so none of
them has ever worked anywhere. The false positives are graded, because a corpus
made only of `CHANGEME` and `${VAR}` would be trivial to sort.

| Grade | Share of false positives | Examples |
|---|---|---|
| hard | 50% | commit SHA, artifact checksum, resource UUID, base64-encoded plaintext |
| medium | 20% | vendor documentation key, published test key, rotated key |
| easy | 30% | `CHANGEME`, `${API_KEY}`, `REDACTED` |

The hard ones are the point. A commit SHA and an AWS secret key are the same
object seen from the value alone: same length, same randomness, no threshold
separates them. Only the variable name next to them settles it, so every value
is placed under a plausible one: `GIT_COMMIT=` against `AWS_SECRET_ACCESS_KEY=`.

## Prefilter

Drops the candidates which cannot be a credential. It reads **only the value**,
never the variable name, the file path or the surrounding lines; a test checks
that the module imports nothing else from the package. A dropped candidate is
gone for good, so recall has to stay at 1.0: not one real secret dropped.

Three explicit rules — unresolved template expression, placeholder word, 3
distinct characters or fewer — plus an entropy floor that vendor token prefixes
(`AKIA`, `ghp_`, `sk_live_`...) skip.

In doubt, a value is kept. A template expression drops a value only when it is
the whole value, and a placeholder word never drops a value made of several
fields (`user:pass`, a URL, a connection string): in
`postgres://admin:…@${DB_HOST}`, the password next to the template may be real.
There is no length rule either: `root12` is short, and still a password.

```bash
$ secret-triage prefilter-sweep
8000 candidates over 20 seeds: 2400 secrets, 5600 false positives

  floor  recall  secrets lost  fp dropped  entropy only
   1.50   1.000             0       36.8%             0   <- default
   2.00   1.000             0       39.2%           140
   3.50   1.000             0       41.3%           255
   3.75   0.989            27       53.2%           924

at the default floor (1.50):
  rule                  first match  only rule
  template_expression           556        556
  placeholder_token            1079       1079
  too_few_distinct              423        347
  low_entropy                     0          0

  false positives dropped
  easy      1680 / 1680   100.0%
  medium     378 / 1120    33.8%
  hard         0 / 2800     0.0%
```

*(excerpt — the command prints every floor from 0 to 5)*

What this says:

- **Recall 1.0 over 2400 secrets**, while over a third of the false positives go:
  every easy one, a third of the medium ones, none of the hard ones. The hard
  ones are left alone on purpose: only their context settles them.
- **Template expressions and placeholder words do most of the work.** The
  distinct-character rule takes the 423 false positives they miss (`null`,
  `TODO`, `N/A`, `xxxx…`); 76 of them, the `xxxx…` kind, sit under the entropy
  floor too, hence 347 in the *only rule* column.
- **The entropy floor adds nothing at its default.** Everything it catches, the
  distinct-character rule already catches. Raising it looks free up to 3.5, but
  it is not: the 140 extra drops at 2.0 are a single zero-padded test
  key from the generator, and above 3 the floor starts eating cache ETags,
  commit SHAs and UUIDs, the hard cases that only context should settle.
- **Why the default stays at 1.5.** Entropy per character can't exceed
  log2(length): an 8-character password scores at most 3.0 however random it is.
  A floor at 3 would silently drop real short passwords — and none exist in this
  corpus, where every secret is 20 characters or more, so the sweep cannot show
  that risk. The floor sits just under `aaaaabcd`, the least random value of 8
  characters or fewer the distinct rule lets through, so it never decides a
  short value on its own.
- **Both numbers flatter the rules.** Synthetic secrets are long random strings
  no rule can match, so recall 1.0 here guards against regressions more than it
  proves anything. And the placeholder vocabulary and the easy false positives
  come from the same hands. Nothing here measures either number on real
  findings.

## Triage

```bash
$ secret-triage triage ~/Library/Application\ Support/secret-triage/corpus/synthetic-42-400.jsonl
400 candidates, 292 sent to google/gemma-4-12b-qat (local, prompt v1, values shown as they are, stays on this machine)
292 answered (0 unusable), 0 calls failed
  131704 tokens in, 14130 out, 27m36s, 8.5 tok/s
  latency p50 5.3s, p95 6.3s, on the last 146 answers
                          precision  recall     f1
  scanner alone               0.300   1.000  0.462
  + prefilter + model         0.682   1.000  0.811
~/Library/Application Support/secret-triage/runs/synthetic-42-400-local-google-gemma-4-12b-qat-v1-20261014-000136.jsonl
```

What the prefilter drops stays out, 108 candidates here. On a scan, what was
settled without a model stays out too, and a value found in several places is
asked once: its answer holds for each of them. Every other one goes to
the model with its file, its rule and the 100 characters around it, under a
versioned prompt: `v1`, pinned by a test, so a better wording becomes `v2` and
never changes what an earlier run meant. The answer must be
`{"verdict", "confidence", "reason"}`, and the local provider constrains the
model to that JSON schema. An answer that doesn't parse is kept as it came and
counted as unusable, never turned into a verdict. A failed call is tried three
times, and five failures in a row stop the run. A finding left without a verdict
counts as flagged: it goes to a human.

Without options, `triage` asks the model chosen in the application. Otherwise:

| `--provider` | What answers | Needs |
|---|---|---|
| `local` | any server speaking the OpenAI chat API on this machine (default `--base-url`: LM Studio, `http://localhost:1234/v1`) | nothing |
| `openai-compatible` | any API speaking it: OpenAI, Mistral, Gemini, OpenRouter, Groq, a company gateway | `--base-url`, a key |
| `anthropic` | Anthropic's Messages API | a key |
| `claude-code` | the `claude` CLI on its own login, tools off, run from an empty folder | the CLI |
| `codex` | the `codex` CLI on its own login | the CLI |

The key is the one saved in the application (in the keychain, one per address),
or the one in the environment variable `--api-key-env NAME` names. An API that
refuses an option (a JSON schema, a temperature) gets the bare request from then
on, and the answer is read out of its prose.

`--exposure` says what the model is shown: `clear`, the value and the 100
characters around it as they are (the default for `local`); `value`, the value
masked; `all`, the value, the file's other values, e-mail addresses and anything
shaped like a password masked (the default for the others). Masked, the model
judges from names and words: on 80 synthetic findings, Gemma 4 12B went from
0.75 precision and 1.00 recall seeing everything, to 0.61 and 0.96 with `all`.

A model elsewhere gets the findings 20 a call (prompt `v3`, the same words for
several numbered findings): the instructions are paid for once a batch. On 80
synthetic findings with Gemma 4 12B:

| Findings a call | Precision | Recall | Tokens in | Time, on this Mac |
|---|---|---|---|---|
| 1 (`v2`) | 0.65 | 1.00 | 39,917 | 324 s |
| 10 (`v3`) | 0.71 | 1.00 | 12,805 | 419 s |
| 20 (`v3`) | 0.73 | 1.00 | 11,121 | 409 s |

A local model keeps one at a time: tokens cost nothing there, and it is faster.
`--batch N` sets it either way, and each run records it. Every OpenAI-style API
is asked not to think before answering (`reasoning_effort: "none"`), which a
classification gains nothing from and which is paid for as tokens out; one that
refuses the option gets the request without it.

A batch on an API or a subscription is billed or counted as they do, and is up
to you and their terms.
`--limit 50` takes the first 50 candidates and estimates how long the whole file
would take: a smoke run before a long one. `--include-dropped` sends the
prefilter's drops to the model as well. `--concurrency N` keeps N calls in
flight.

The run file in the data folder's `runs/` holds the settings on its first line (provider,
model, prompt version, what the model was shown, source file and its SHA-256), then one line per answer as
it arrives: verdict, confidence, reason, tokens, latency, and cost when the
provider gives one. A run cut short keeps what it got.

What this says, for Gemma 4 12B QAT (Q4_0, in LM Studio, on a MacBook Air M5
with 24 GB):

- **No real secret lost.** All 120 kept, while precision goes from 0.30 to 0.68:
  56 of the 280 false positives are still flagged.
- **Hard cases read from their name.** No commit SHA, checksum or UUID is
  flagged, one cache ETag and one SSH public key are. What gets through: test
  fixture signatures (13 of 18), base64-encoded plaintext (13 of 19), request
  nonces (6 of 14). Random-looking, under a name that doesn't settle it.
- **Medium cases are the weak spot.** A key marked as rotated in a changelog is
  flagged every time (12 of 12), a vendor test key 10 times out of 12. They have
  the exact shape of a live key, and nothing in 100 characters says they are
  dead. Published sample tokens: 0 of 8.
- **The confidence says nothing.** 1.0 on 213 answers, 0.9 on the other 79: no
  threshold can be swept on it.
- **No thinking.** Gemma 4 reasons before answering by default, about 300 tokens
  and 30 s a call here. The local provider sends `reasoning_effort: "none"`: 5 s
  a call.
- **Same caveat as the prefilter.** The corpus and the prompt come from the same
  hands. Numbers on real findings will come from reviewed scans.

## Corpora made of real files

The synthetic corpus guards against regressions, but its values and their
surroundings come from the same hands as the rules. Two corpora made of real
files measure the tool the way it is used: a folder goes in, the scan and the
triage run as on a share, and `score` compares what came out with an answer key,
`answers.jsonl`, one line per value with its file and what it is. Recall counts
every secret of the key, those the scanner never saw included. A finding no answer
covers is counted as not a secret. Both are built on this machine, in the data
folder's `corpus/`, and never go into git.

```bash
secret-triage govdocs --zips 1 --seed 1        # or: secret-triage creddata --files 300 --seed 1
secret-triage scan <the corpus>/files
secret-triage triage <the scan file>           # optional: score works on the scan alone too
secret-triage score <the scan file>
```

### GovDocs1, with made-up passwords planted

[GovDocs1](https://digitalcorpora.org/corpora/files/) is about a million documents
gathered from US government web sites, free to redistribute: Word, Excel,
PowerPoint, PDF, web pages, text, as people wrote them, data files included. It
comes in zips of a thousand documents (490 MB each, downloaded once). `govdocs`
copies every document of the zips asked for, and plants values in some of those
with 200 to 100,000 characters of text: 10% get a made-up password or key, 6% a
decoy only, and 3 in 10 of the first get a decoy too. A planted document keeps its
text and its number, and is saved again as `.txt`, `.docx`, `.xlsx`, `.csv` or
`.html`. A password is written down in one of ten ways: next to its label in
English or French, in a sentence in either, as `system: user / password`, as a
Wi-Fi key, inside a URL, on the line under its account, in a table of accounts,
or as a token in GitHub's or Slack's format. Most are a word and a year, some
random, some three words. The decoys are shaped like passwords and aren't: a
contract, a docket, a serial, a version, a user name, a ticket, an invoice, a part
number, each after its own words. The same zips and seed build the same corpus,
byte for byte. A password isn't expected in public government documents, but
isn't ruled out: what no answer covers counts as not a secret.

Zip 000, seed 1: 981 documents, 157 with a value planted, 108 passwords and keys,
87 decoys.

```
108 secrets in the key, 87 other answers; 12084 findings; google/gemma-4-12b-qat, prompt v2
                         precision  recall
  scanner alone              0.009   1.000   (108 of 108 secrets, 12084 flagged)
  + prefilter, settle        0.009   1.000   (108 of 108 secrets, 11887 flagged)
  + the model                0.519   1.000   (108 of 108 secrets, 208 flagged)
flagged, by what decided: format 4 (4 right), label 76 (70 right), model 128 (34 right)
  kind                   label        found  flagged    of
  key                    secret           4        4     4
  label                  secret          18       18    18
  label-fr               secret          16       16    16
  login                  secret          12       12    12
  next-line              secret           6        6     6
  sentence               secret          11       11    11
  sentence-fr            secret           3        3     3
  table                  secret          26       26    26
  url                    secret           7        7     7
  wifi                   secret           5        5     5
  decoy-contract         not_secret       9        1     9
  decoy-docket           not_secret      11        0    11
  decoy-invoice          not_secret      10        1    10
  decoy-part             not_secret      14        0    14
  decoy-serial           not_secret      12        0    12
  decoy-ticket           not_secret      10        0    10
  decoy-username         not_secret      11        2    14
  decoy-version          not_secret       7        0     7
```

The model was asked about 10,186 values, each once: 6 h 44 min with 4 in flight
(the run was paused overnight, the pause taken out), 5.55 M tokens in and 482 k
out, 9.4 s a call at the median and 11.1 s at p95 on the second half of the run.

### CredData

[CredData](https://github.com/Samsung/CredData) (Samsung, Apache-2.0) is
credentials marked up by hand in 297 open-source repositories: 68,101 lines in
11,565 files, 15,758 marked as credentials (T), 48,261 as not (F), 4,082
undecided (X, left out of every count). Its own script builds it: it fetches each
repository at the commit the markup was made on, keeps the files the markup names,
and replaces every real credential with a made-up one of the same shape.
`creddata` runs that script once, at a pinned commit (it needs `git` and `uv`,
about ten minutes and a few GB the first time, 1 GB kept), then copies a sample of
`--files` files into a corpus with their part of the markup. A finding is matched
to the markup by its line, and by its value where the markup gives one. Its
credentials are wider than passwords: keys, tokens, private keys, nonces, UUIDs
used as keys. Its 80-odd categories are grouped in six families.

300 files, seed 1: 502 credentials, 1,065 marked as not one, 139 undecided.

```
502 secrets in the key, 1204 other answers; 4869 findings; google/gemma-4-12b-qat, prompt v2
                         precision  recall
  scanner alone              0.086   0.566   (284 of 502 secrets, 4869 flagged)
  + prefilter, settle        0.087   0.566   (284 of 502 secrets, 4821 flagged)
  + the model                0.611   0.478   (240 of 502 secrets, 609 flagged)
flagged, by what decided: format 22 (22 right), label 223 (89 right), model 364 (261 right)
  kind                   label        found  flagged    of
  in a URL or a header   secret           8        8    11
  key, token, secret     secret         123      118   157
  nonce, salt            secret          28       11    34
  password               secret          87       87    94
  private key            secret          14       14    14
  uuid                   secret          24        2   192
  in a URL or a header   not_secret       2        0    26
  key, token, secret     not_secret      57        2   775
  nonce, salt            not_secret       0        0     6
  password               not_secret     122      103   248
  private key            not_secret       1        0     1
  uuid                   not_secret       0        0     9
```

The model was asked about 4,322 values, each once: 2 h 58 min with 4 in flight,
2.37 M tokens in and 197 k out, 9.8 s a call at the median and 12.5 s at p95 on
the second half of the run.

### What they say so far

- **The scanner misses next to nothing it looks for.** Every planted password
  and key in GovDocs1. In CredData, 87 of 94 passwords, all 14 private keys, 123
  of 157 keys, tokens and secrets. UUIDs are left out on purpose (24 of 192):
  most UUIDs are ids, and the wide net passes over them.
- **They found three faults, now fixed.** A password ending in `$` (`Liberty$`)
  was missed: the `$` was taken for the start of a variable. Numbers
  (`1.433646e+03`) were 76% of what a thousand documents sent to the model. And
  a town called *Pass* in a table (`GRANTS PASS | 97528`) read as a password
  label: `|` now only follows a whole label.
- **What settles without a model is right where it is narrow.** Known formats:
  26 of 26. Next to its label: 70 of 76 in documents, but 89 of 223 in code, where
  `password = os.getenv(...)` and test values sit next to the word. A random
  string: 67 of 84 in code, 3 of 79 in documents, most of them the link tokens
  of one web page. Both go to the model now.
- **The wide net costs model time.** GovDocs1 zip 000 leaves 53,413 values for
  the model, most of them from a few data files; CredData's 300 files, 6,328.
  Gemma 4 12B answers one about every 2.4 seconds here with 4 in flight: a day
  and a half for a GovDocs1 zip. Hence the limit: a file where the wide net finds
  more than 200 values is data, and only the other rules read it. That leaves
  10,186 values for GovDocs1 and 4,322 for CredData, with no secret of either
  lost (at 100, CredData lost 20).
- **The model takes the noise away without losing a password.** In GovDocs1, it
  keeps all 108 planted secrets and sets aside 83 of the 87 decoys: 11,887
  findings become 208, precision goes from 0.009 to 0.519. In CredData, it keeps
  every password the scanner found (87) and every private key: 4,821 findings
  become 609, precision goes from 0.087 to 0.611. What it lets go there, recall
  0.566 down to 0.478, is 22 UUIDs, 17 nonces and salts and 5 keys: values
  CredData counts as credentials, seldom a password someone has to change.
- **The label goes to the model too.** The runs above were made while a
  password next to its label was still settled without a model. Asked about
  those too (233 values in CredData, 74 in GovDocs1, 12 minutes), the model set
  aside 128 of the 134 wrong in code for 1 password lost of 87, and the 6 wrong
  in documents for none: precision 0.611 to 0.773 on CredData (recall 0.478 to
  0.476), 0.519 to 0.535 on GovDocs1 (recall still 1.000).
- **What is left** is the model's own false alarms: in documents, 94 out of some
  10,000 values, 90 of them values nobody planted, counted as not secrets.

## Adapt it to your company

Each file of `src/secret_triage/` does one job. What a team usually wants to
change, and where:

| To… | Change | How |
|---|---|---|
| add a column to the CSV export | `report.py` | a line in `COLUMNS`: its header in English and French, and what the cell holds |
| keep something a source knows about each file: its owner, a department, a label | the source's module in `sources/` (`confluence.py`, `sharepoint.py`…) | a key in the `about` it gives each `SourceFile`. It follows every finding in that file, shows on the finding's page and becomes a CSV column, with nothing else to change |
| set aside or confirm the company's own value formats: staff ids, internal tokens | nothing | **Settings › House formats**, in the application |
| detect something else | `scanners/betterleaks.toml` | a `[[rules]]` block (a Go regular expression), and its test in `tests/test_betterleaks.py` |
| offer another API in the model list | `config.py` | a line in `API_PRESETS` |
| read a new kind of source | `sources/`, then `registry.py`, `workspace.py` and the Sources page | a module whose `walk()` yields `SourceFile`s, its type saved in the registry, and how a scan walks it |

Who made each file and who changed it last come from Confluence, SharePoint or
OneDrive (Microsoft Graph) and Git (the author of the commit that added the
value), as far as each one says: a source that doesn't say leaves them empty,
and nothing waits on them. The finding's page names them, and **Warn them by
e-mail** opens your own mail client with a message to them, the value masked:
the tool itself sends nothing.

`uv run pytest` and `uv run ruff check .` after a change: the CI runs both on
Windows, macOS and Linux.

## Development

```bash
git clone https://github.com/Youcefffj/llm-secret-triage.git
cd llm-secret-triage
uv sync
uv run pytest
uv run ruff check .
```

From a clone, the commands run as `uv run secret-triage …`. The CI runs the tests
on Windows, macOS and Linux, Python 3.10 and 3.13, with betterleaks fetched by
`secret-triage setup` as a user would.

## Security

- **No dataset in git.** Scans, runs and corpora live in the data folder,
  outside the repository; corpora are regenerated from their seed, never
  committed.
- **No credential is ever tried.** Nothing the tool finds is tested against the
  service it belongs to. Betterleaks can try the keys it finds: it is never run
  with `--validation`, nor allowed to read rules from the scanned folder.
- **Passwords of the sources stay in the keychain.** An SMB password, a
  Confluence or Bitbucket token, an Entra ID application secret go to Windows
  Credential Manager, the macOS Keychain or the Secret Service, never to a file,
  and the application never shows them again. A Git token reaches git through its
  environment, never a command line.
  TLS certificates are always checked (`SSL_CERT_FILE` for a company authority).
- **Raw values stay on the machine unless you choose otherwise.** `scan`,
  `review` and `ui` talk to nothing beyond it but the sources they read, and
  `setup` downloads betterleaks, nothing else. `triage` sends what the chosen
  exposure allows: to a local model, everything by default; to an API or a
  subscription, by default nothing that could be a secret. Each run records the
  exposure it ran with. The CLIs get the prompt through their standard input:
  text from the scanned files never reaches a command line.

## License

MIT, see [LICENSE](LICENSE).
