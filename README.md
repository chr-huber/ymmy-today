# ymmy

A language learning app that turns real news into CEFR-levelled reading material.

The pipeline selects relevant articles, simplifies them to the target language and level, and generates vocabulary and grammar notes. Articles are tagged by topic (World, Economics, Life) and CEFR level (A1, A2, B1).

**Supported learning languages:** Finnish, Swedish, German (the scheduled runs produce Finnish and Swedish)

**Sources:** Yle Uutiset, BBC World, DR Nyheder, Tagesschau, ORF, Euronews, The Guardian, BBC Science, DW English

## Stack

- **Backend:** Python, FastAPI, Jinja2
- **Frontend:** Tailwind CSS v3, Alpine.js
- **Database:** SQLite (local: `ymmy.db`, production: `/data/news.db`, i.e. `storage/` on the VPS)
- **LLM pipeline:** Mistral Small (selection, levelling, simplification), Mistral Large 4, medium reasoning (review) — see [Pipeline](#pipeline)
- **Hosting:** own VPS, Docker Compose behind Caddy — see [Deploy](#deploy)
- **Scheduling:** supercronic in the `ymmy-cron` container (2 pipeline runs per weekday + weekly digest)

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows (Git Bash): source .venv/Scripts/activate
pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env               # fill in API keys
./build_tailwind.sh                # downloads the Tailwind CLI on first run
python -m uvicorn api.main:app --reload --port 8000
```

Open `http://localhost:8000`. Run the tests with `pytest`.

`static/css/tailwind.css` is generated (and git-ignored): rerun `./build_tailwind.sh`
after changing Tailwind classes in a template, then restart the server so the
stylesheet link picks up the new version. The Docker image builds it on deploy.

## Environment variables

```env
LLM_PROVIDER=mistral              # mistral | deepseek | claude | openai | gemini | qwen
REVIEW_LLM_PROVIDER=mistral      # second-pass reviewer (uses REVIEW_MISTRAL_MODEL)
REVIEW_FALLBACK_PROVIDER=mistral # retried once if the reviewer fails; empty disables

MISTRAL_API_KEY=...
MISTRAL_MODEL=mistral-small-latest
REVIEW_MISTRAL_MODEL=mistral-large-4       # a reasoning model: keep its effort low
REVIEW_MISTRAL_REASONING_EFFORT=medium       # low | medium | high; empty for non-reasoning models

ANTHROPIC_API_KEY=...
CLAUDE_MODEL=claude-sonnet-4-6

DEEPSEEK_API_KEY=...
DEEPSEEK_MODEL=deepseek-chat

OPENAI_API_KEY=...
OPENAI_MODEL=gpt-4o-mini

GEMINI_API_KEY=...
GEMINI_MODEL=gemini-2.5-pro

QWEN_API_KEY=...                 # or DASHSCOPE_API_KEY; QwenCloud, OpenAI-compatible
QWEN_MODEL=qwen3.7-plus          # qwen3.8-max | qwen3.7-plus | qwen3.7-flash

DATABASE_PATH=ymmy.db

ADMIN_EMAIL=...                  # magic-link sign-in destination
ADMIN_LOGIN_TOKEN_MINUTES=15
ADMIN_SESSION_DAYS=30
ADMIN_USERNAME=admin
ADMIN_PASSWORD=...               # machine credential for cron; required in production
SESSION_SECRET_KEY=...           # required in production
APP_BASE_URL=https://ymmy.today      # used in email links

SMTP_HOST=...                    # sign-in links, confirmations, weekly digest
SMTP_PORT=587
SMTP_USERNAME=...
SMTP_PASSWORD=...
SMTP_FROM=...

MAX_SIGNUPS_PER_IP_PER_DAY=3
MAX_SUBSCRIPTIONS_PER_IP_PER_DAY=3
BLOCKED_EMAIL_DOMAINS=           # extra domains to reject, comma-separated

TTS_PROVIDER=none                # gemini | none
GEMINI_TTS_MODEL=gemini-2.5-flash-preview-tts   # reuses GEMINI_API_KEY
GEMINI_VOICE_FINNISH=Kore
GEMINI_VOICE_SWEDISH=Kore
TTS_AUDIO_FORMAT=mp3             # mp3 | opus
TTS_CACHE_MAX_FILES=10           # 0 disables the cap
AUDIO_DIR=                       # defaults to an "audio" folder next to the DB
```

## Read-aloud audio

Article pages have a **Listen** button on the full text, with pause/resume and a
seekable progress bar. It is shown to signed-in readers only, and `/api/audio`
returns `401` to anonymous requests, so anonymous traffic never costs a synthesis.

With `TTS_PROVIDER=none` it uses the browser's built-in speech, which depends on
voices installed on the reader's device — often absent or wrong-accented for
Finnish. `TTS_PROVIDER=gemini` serves real synthesised audio instead, using the
same `GEMINI_API_KEY` the pipeline already uses. Get one free at
[aistudio.google.com/apikey](https://aistudio.google.com/apikey) — no billing
setup required.

Audio is generated **lazily on first listen**, not during the pipeline, and then
cached on disk under `AUDIO_DIR` (`storage/audio` on the VPS). Most processed
articles are never listened to, so this avoids paying to synthesise audio nobody
hears. Each article/language/level costs exactly one synthesis regardless of how
many people play it. If synthesis fails, the front-end silently falls back to
browser speech.

Only the full text has audio — the sentence-by-sentence list does not.

### Audio format

Gemini's API returns raw PCM with no output-format option, so `ffmpeg` compresses
it locally (~6x smaller as MP3, ~9x as Opus). `ffmpeg` is installed in the Docker
image; without it, audio is stored as uncompressed WAV instead.

Set `TTS_AUDIO_FORMAT=mp3` (default) or `opus`. MP3 plays everywhere; Opus is
~35% smaller at equivalent speech quality but Ogg/Opus support on Safari/iOS has
been unreliable, so it's only worth it if you know your readers aren't there.

The cache filename carries the stored format, and the `Content-Type` is derived
from the file actually on disk, so changing codec generates fresh files rather
than serving bytes that contradict the header.

### Cache size

`TTS_CACHE_MAX_FILES` (default 10) caps how many files are kept. Past that, the
least-recently-played is deleted after each new synthesis; playing an article
refreshes its timestamp, so popular articles survive. Eviction is safe — a pruned
article just costs one synthesis the next time somebody plays it. Set `0` to
disable the cap. Prune manually with:

```bash
python -m services.tts_service --prune        # apply the configured cap
python -m services.tts_service --prune 20     # or an explicit one
```

### Picking a voice

Voices are language-neutral names — the model infers the language from the text,
so there is no per-locale voice to choose. `Kore` is the default.

```bash
python -m services.tts_service --list-voices
python -m services.tts_service --say "Tänään alkoi uusi kouluvuosi." --voice Puck
```

Delete the cached file for an article after changing voice or model, or you will
keep hearing the old version.

## Spam protection

The weekly digest sign-up is only offered to signed-in readers; `/subscribe`
redirects anonymous requests to `/login` without writing anything.

Public forms (`/register`, `/subscribe`) run four layers, in `services/antibot.py`:

1. **Honeypot** — a hidden `website` field; any submission that fills it is dropped.
2. **Time trap** — a signed timestamp in the form; submissions faster than 2–3s are rejected.
3. **Validation** — strict email syntax, a disposable-provider blocklist, and a username
   check that rejects URL- and spam-shaped names.
4. **Per-IP daily quota** — counted in the database, so it survives machine restarts
   (unlike the in-memory `slowapi` limits, which act as a secondary backstop).

Signup IPs are recorded and surfaced in the admin panel: `/admin/users` and
`/admin/newsletter` flag addresses sharing an IP, which is the clearest bot tell.
Both pages support per-row delete, checkbox bulk delete, and a one-click purge of
unconfirmed signups older than N days.

## Admin sign-in

The admin panel admits two kinds of caller, and `require_admin` in `api/main.py`
routes them apart by whether an `Authorization` header is present:

| Caller | Method | On failure |
|---|---|---|
| You, in a browser | magic link → signed session cookie, valid `ADMIN_SESSION_DAYS` | redirect to `/admin/login` |
| The `ymmy-cron` container | HTTP Basic Auth with `ADMIN_PASSWORD` | `401` with `WWW-Authenticate`, so curl fails loudly |

To sign in, open `/admin` — you are redirected to `/admin/login`, which has a single
button. It emails a link to `ADMIN_EMAIL`; the address is never taken from user
input, so there is no field to enumerate or mistype. Clicking the link lands on a
confirm page and only the confirm button spends the token, so mail scanners that
prefetch links (Outlook Safe Links and friends) cannot burn it first.

Tokens are stored as SHA-256 hashes, expire after `ADMIN_LOGIN_TOKEN_MINUTES`, are
single-use, and requesting a new link voids any outstanding one.

`ADMIN_PASSWORD` is therefore a machine credential only — you never type it. Rotate
it in the server's `/opt/ymmy/.env`; both containers read that file, so recreate
them afterwards:

```bash
cd /opt/ymmy && sudo docker compose up -d --force-recreate
```

Changing `SESSION_SECRET_KEY` signs you out of admin, logs every user out, and
invalidates in-flight form tokens.

If `ADMIN_EMAIL` or SMTP is unconfigured, the login page says so and Basic Auth
remains the way in — so a broken mail setup cannot lock you out of your own panel.

## Pipeline

The pipeline runs automatically in the `ymmy-cron` container (supercronic
reading `crontab`) — weekdays at 05:00 and 15:00 UTC, plus
the weekly digest on Sundays at 05:00 UTC. Both jobs `curl` admin endpoints with
HTTP Basic Auth using the app's `ADMIN_PASSWORD` secret. The digest only goes out
while it is switched on under "Public features" in `/admin`.

1. **Ingest** — fetch RSS feeds, store new articles
2. **Select** — the LLM picks the top N most relevant, non-overlapping articles and assigns topic + CEFR level
3. **Process** — two LLM steps per article and language (below)
4. **Log** — run recorded in `auto_pick_runs` for feed pagination

| Step | Setting | Production |
|---|---|---|
| Select headlines, rate difficulty | `LLM_PROVIDER` | Mistral Small |
| Step 1: simplify + translate | `LLM_PROVIDER` | Mistral Small |
| Step 2: review, key words, grammar notes | `REVIEW_LLM_PROVIDER` | Mistral Large 4 (medium reasoning) |
| Step 2 fallback, if the reviewer errors or returns bad JSON | `REVIEW_FALLBACK_PROVIDER` | none (same provider) |
| Weekly digest selection + intro | fixed in `newsletter_service.py` | Mistral Small |
| Read-aloud audio | `TTS_PROVIDER` | Gemini TTS |

A fallback is recorded as a `warning` pipeline event naming the reviewer's error.

Trigger manually via the admin panel at `/admin`.

## Deploy

Production runs on a VPS in `/opt/ymmy` with `docker compose` (`docker-compose.yml`):
the `ymmy` container serves the app on `127.0.0.1:8750` behind the system Caddy
(`ymmy.today`; `www` redirects), and `ymmy-cron` runs the `crontab` against it.
The server keeps its own `.env` and the database + audio cache in `storage/`
(mounted at `/data`), so deploys never touch them.

```bash
DEPLOY_SSH="-i ~/.ssh/<key> <user>@<host>" ./deploy.sh
```

The SQLite database is snapshotted nightly into the server's offsite backups.
Moved from Fly.io on 2026-12-03.

## Key files

- `api/main.py` — FastAPI routes
- `services/news_service.py` — ingestion, LLM pipeline, database
- `services/admin_service.py` — admin dashboards, cost tracking
- `services/tts_service.py` — read-aloud synthesis with on-disk caching
- `templates/` — Jinja2 HTML templates
- `Dockerfile` — builds Tailwind CSS and runs uvicorn
- `services/antibot.py` — honeypot, time trap, email/username validation, per-IP quotas
- `services/admin_auth.py` — passwordless admin sign-in (magic link + session)
- `docker-compose.yml` + `deploy.sh` — production setup (`app` + `cron` containers)
- `crontab` — schedule run by supercronic in the `ymmy-cron` container
