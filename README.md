# SecureTasks

Self-hosted, end-to-end-secured task manager: one server per company, Android client.

## Status
- **Milestone 1 (done):** company CA, TLS 1.3 only, CA pinned on the phone, client certificates.
- **Milestone 2a (done):** accounts.
  - First account + one-time setup code -> **admin**. Later accounts -> **member**.
  - Email verification code (demo inbox: Mailpit, http://127.0.0.1:8025).
  - The **server signs the phone's certificate** during registration (no more sign-client.sh).
  - Sign-in = password + this phone's certificate -> 12-hour session that only works from this phone.
  - 5 wrong codes or passwords -> blocked (code: start again; password: 15 minutes).
- **Milestone 2b (done):** encrypted local database (SQLCipher) on the phone.
  - Holds the account settings and the session (you stay signed in for up to 12 hours).
  - Its key is wrapped by a Keystore key (StrongBox if available) usable only while unlocked.
  - "Forget server" destroys that key: the database file becomes unreadable (crypto-shredding).
  - Demo proof: `adb exec-out run-as dev.securetasks.app cat databases/acct_default.db | head -c 64 | xxd`
    shows random bytes, not the "SQLite format 3" header of a normal database.

- **Milestone 3a (done):** organisation.
  - Signed-in people invite an email address as **reports to me** (subordinate) or **equal**.
  - Invites expire after 7 days (then deleted). Once the admin exists, registration is invite-only.
  - Accept / decline in the app. Accepting creates the relation; loops in the hierarchy are refused.
  - "People" shows everyone and how they relate to you.

- **Account switcher (done):** several accounts on one phone, for testing and the demo.
  - Each account has its own TLS key, certificate, encrypted database and session.
  - Coloured account bar at the top; a coloured stripe shows the active account on the mirror.
  - Opening an enrollment or invite link ADDS an account; it never replaces one.
  - "Remove this account from the phone" destroys that account's keys and database.

- **Milestone 3b (done):** signed memberships.
  - Registering through an invite link accepts that invite automatically.
  - Every account gets a personal **signing key** (StrongBox if available; fingerprint for every use).
  - Newcomers are **pending** until the person who invited them (or the admin) approves them:
    compare the **safety code**, then **Approve with fingerprint**. The phone signs
    "<approver> confirms <newcomer> uses key <hash>". Pending people can't invite anyone.
  - Every phone checks every approval signature up to the admin's key, which it remembers the first
    time it sees it. People show ✓ verified, ⏳ waiting, or ⚠ not proven.
  - Demo attack: `docker compose exec db psql -U securetasks -c "update users set membership='certified' where email='<pending person>'"`
    then Refresh: the server now says "certified", every phone still shows ⚠ (no valid signature).
  - Moving the admin account to another phone/slot creates a new admin key: phones that saw the old one
    show "admin key CHANGED" (production path: an admin key rotation ceremony).

- **Milestone 4a (done):** end-to-end encrypted tasks.
  - Create / edit / change status / delete your own tasks. Title, description and deadline are
    encrypted ON THE PHONE (AES-256-GCM, one random key per task).
  - The task key is wrapped with your **hybrid post-quantum key** (X25519 + ML-KEM-768); that key
    pair lives only in your account's encrypted database.
  - Every change is a statement signed with your fingerprint that names the previous change (hash
    chain), carries a counter (no replays) and the hash of the ciphertext. The server checks all of it.
  - The phone re-checks the latest signature and decrypts. Anything off shows ⚠ instead.
  - Delete = crypto-shredding: ciphertext and every wrapped key destroyed on the server, key destroyed on the phone.
  - Demo: the server only has ciphertext:
    `docker compose exec db psql -U securetasks -c "select id, status, version, encode(substr(ciphertext,1,24),'hex') from tasks"`
  - Demo attack: flip one byte of a task's ciphertext, then Refresh on the phone -> ⚠ tampered:
    `docker compose exec db psql -U securetasks -c "update tasks set ciphertext = overlay(ciphertext placing '\\x00'::bytea from 20 for 1) where not deleted"`

- **Milestone 4b (done):** audit logs, on the server AND on each phone.
  - Server: every important action (accounts, logins, invites, approvals, every task change) is an
    entry in an append-only table (the database refuses UPDATE/DELETE). Each entry's hash includes the
    previous one; every 10 entries the server signs the latest hash with its own audit key.
  - Phone: each account keeps its own hash-chained log of what it did (in its encrypted database).
  - **Audit log -> Check**: verifies the phone's chain, the server's signed checkpoints, and that the
    signed actions match on both sides. Admin: **Verify whole server log** checks every link.
  - Demo attack: `infra/scripts/db.sh "update audit_log set action='nothing' where seq=3"` -> refused
    (append-only). Then as the database owner, bypass it:
    `infra/scripts/db.sh "alter table audit_log disable trigger audit_log_no_change; update audit_log set action='nothing' where seq=3; alter table audit_log enable trigger audit_log_no_change"`
    -> admin taps **Verify whole server log**: "Server chain BROKEN: entry 3 was altered".

- **Milestone 5 (done):** assignment and delegation.
  - Each person publishes their encryption key **signed with their fingerprint** ("Your membership"
    card), so the server can't swap in its own key to read tasks given to them.
  - **Delegate** gives a task to someone: the task key is wrapped for their key only, the hand-off is
    signed. The chain shows above the card ("ceo → ana → you · 2 of 3 levels used").
  - Rules, enforced by the app (only valid people offered), the server (refuses), and provable from
    the signatures (every phone re-checks every hand-off):
    at most 3 levels · nobody receives a task twice (creator included) · only to people you manage
    (at any distance) or your equals, never upward.
  - Recipients can change the status and delegate further; only the creator edits or deletes.
  - Demo attack (4th level refused by the server, shown in the terminal):
    have the level-3 person try in the app (no Delegate button), then show the server log line
    `docker compose logs api | grep -i "level 3 of 3"` after a crafted request, or simply point at the
    `CHECK (depth BETWEEN 1 AND 3)` in the database: `infra/scripts/db.sh "\\d task_edges"`.

- **Milestone 6 (done):** groups.
  - **Groups** card: create a group (you become its **leader**). The leader adds people, makes them
    **sub-leader** or **member**, and removes them; each change is signed with the leader's fingerprint.
    Every phone checks each member record ("🔒 ✓ signed by leader") before trusting it.
  - **Delegate → Group …** gives a task to a whole group: one hand-off (one level of the 3), the task key
    wrapped for each member who doesn't have it yet. Shown as `ceo → [Design]`.
  - People added later don't get the group's earlier tasks (only what's given to the group afterwards).
  - Removing someone deletes, on the server, their keys for tasks they had through that group.
  - Encryption: per-member key wrapping (hybrid X25519 + ML-KEM-768). Production path: MLS (RFC 9420)
    group keys with automatic rotation on every membership change.

- **Milestone 7 (done):** graph view. **Graph** on a task draws its delegation tree (Compose
  Canvas): nodes = people (group hand-offs expanded into members), arrows = hand-offs with 🔒 when the
  signature verifies on this phone (⚠ in red when not), colour = task status, purple = creator,
  yellow ring = whoever made the last change, plus "N of 3 levels used".

- **Milestone 8 (done):** notifications, with no third-party push service.
  - App open: a WebSocket to your own server (same TLS 1.3 + pinning + client certificate; "● live" at
    the top). Events are content-free ("task X changed"); the app syncs and decrypts by itself.
  - App closed: a WorkManager check every 15 minutes while the phone is unlocked.
  - Notifications: "New task for you: <title>" and "✓ Done: <title>", only when the latest signed
    change checks out. Lock screen: "SecureTasks · 1 update", no content.
  - Production path: self-hosted push (ntfy / UnifiedPush) to wake phones instantly.

- **Milestone 9 (done, bonus):** splitting and automatic completion.
  - Only the **leader of the group a task was given to** sees **Split** (app), the server refuses a
    split signed by anyone else, and the signed split record names the leader, the main task, the
    subtask and the member.
  - Each subtask goes to one member (level 1 of its own chain), readable by the leader and that member
    only. Members can delegate it inside the group (2 more levels) but can't split it.
  - Once a task is split, **only its owner** can change its status (app hides the button, server
    refuses); otherwise it completes **by itself when every subtask is done** (server mark, everyone
    notified). A progress bar shows subtasks done / total.
  - Demo attack: a non-leader can't see Split; to show the server refusing one, use the README of
    milestone 11 (demo scripts) or point at `createSubtask` in Tasks.kt.

- **Milestone 10 (this step):** admin panel, policy switches, device check.
  - **Admin panel** (admin only, bottom of the screen): enforce / report-only for screen capture,
    USB debugging and the device check; minimum security patch; invite expiry; wipe-after-unused days;
    optional pin of the app's signing key. Publishing needs the admin's **fingerprint**.
  - Phones apply a policy only if the **admin key they trust signed it**, it names this server, and its
    version isn't older than the one they have (the server can't switch protections off or roll back).
  - **Enforce** blocks; **report** allows and writes `would_have_blocked_…` to the audit log.
    Defaults: screen capture = enforce (screenshots and the scrcpy mirror show black), USB debugging =
    report (the demo needs adb), device check = report.
  - **Device check (Android Key Attestation):** after sign-in (and with "Run device check") the phone
    makes a throw-away key carrying a one-time server challenge; the **server** verifies the chain up to
    Google's roots, the revocation list, locked bootloader / verified boot, security patch, app package
    and signing key. Result: Security status card and the admin's people list.
    With device check = enforce, tasks, groups and approvals are refused from phones that didn't pass
    in the last 24 hours.
  - Overlay protection (no tapjacking), and accounts unused for longer than the policy allows are
    destroyed when the app starts.
  - Pinning the signing key pins whatever key built the app you run now (Android Studio's debug key
    for the demo). Any other build of the app then fails the device check.

## Assistant (local model, exact answers)

**Setup, once:** run `infra/scripts/ai-setup.sh`.
- If Ollama on this laptop already has `qwen2.5:3b`, the script copies the model files into the
  server's own Ollama container (no download). Otherwise the container downloads it (about 2 GB).
- The container has **no published port**. Only the API reaches it, and `test-tls.sh` checks
  that port 11434 is closed.

**Each person's availability:** Account tab → My availability.
- Working days and hours. The default is Monday to Friday, 09:00-17:00.
- Busy periods. Only times are stored, never what the person is doing.

**Asking:** Assistant tab.
1. Pick people ("Ask about").
2. Ask, for example: "When are these people available between 12 and 16 today?"

**How it stays exact:**
- The model (qwen2.5:3b) only fills in the arguments of one read-only tool, `find_availability`:
  who, which days and which hours.
- The server computes the free times in code: working hours minus busy periods, then the overlap
  for "everyone". The app shows that computed result as its own card, labelled "Computed exactly".
  It is never the model's own text.
- If a small model answers without calling the tool, the server asks it once more to use the tool.

**What the model can see:** emails, group names and free/busy times. It never sees task contents:
the server can't read them, since they are end-to-end encrypted. The model can't change anything.
Each question is written to the audit log (`assistant_question`). The model answers one question
at a time.

## Web dashboard (laptop only, read-only)

`dev-up.sh` prints the address and password at the end: **https://localhost:8444**
(the password is in `infra/secrets/dashboard_password`).

What it shows (refreshes every 5 s):
- **Overview:** audit chain status, people, phones, tasks, groups, and the company policy with its
  admin signature re-checked.
- **Audit log:** every server entry, newest first. Each hash, each link and each signed head is
  re-verified on every refresh. Tampered rows are red; "would have blocked", refused and failed
  entries are orange. Use the filter box to search.
- **People:** role, approval, signing-key safety code, phones, last sign-in, device check, lockouts.
- **Devices:** certificates (active, revoked or expired) and the device check result for each.
- **Tasks:** status, creator, delegation depth and subtask progress. The content is shown as
  "🔒 encrypted, N bytes", because the server can't read it.
- **Groups:** leader and members with their roles.

Why it is safe:
- It is **read-only**. Policy, approvals and tasks still need a fingerprint signature on a phone, so
  a stolen dashboard password can't weaken anything.
- It is published on **127.0.0.1 only**. It is never forwarded to phones, and the phone port (8443)
  answers 404 for `/dashboard`.
- It uses TLS 1.3 with the company certificate and a strict Content-Security-Policy. It loads
  no outside scripts.
- Session cookies are HttpOnly, Secure and SameSite=Strict, and expire after 30 minutes idle. 5
  wrong passwords lock sign-in for 60 s. Logins and failed logins go into the audit log.

**Trust the company CA in your browser once** (otherwise you get a certificate warning):
```bash
cp infra/secrets/tls/ca.crt ~/securetasks-ca.crt
```
- Chrome / Chromium: Settings → Privacy and security → Security → Manage certificates → Authorities
  (on Linux: "Manage imported certificates from Linux") → Import `~/securetasks-ca.crt` → tick
  "Trust this certificate for identifying websites".
- Firefox: Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import →
  tick "Trust this CA to identify websites".

## Looking at the server database
`infra/scripts/db.sh` opens psql (`\dt` lists tables, `\d tasks` shows one, `\q` quits), or run one query:
```bash
infra/scripts/db.sh "select email, role, membership from users"
infra/scripts/db.sh "select id, status, version, encode(substr(ciphertext,1,24),'hex') as ciphertext from tasks"
infra/scripts/db.sh "select seq, actor, action, target, left(entry_hash,12) from audit_log order by seq"
```

## Layout
```
app/      Android client (Compose)
shared/   plain Kotlin: protocol DTOs, enrollment link, policy constants
server/   Ktor API (built on the host, copied into a small JRE image)
infra/    docker-compose.yml, Caddyfile, scripts/, secrets/ (generated, git-ignored)
```

## One-time setup
1. Gradle wrapper from SecProbe **in this folder**: `gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar`.
2. `local.properties`: `sdk.dir=/home/<you>/android-sdk`
3. `infra/scripts/install.sh` (once; creates the company CA, certificates, enrollment link).

## Every session (Android Studio Terminal tab, in this folder)
```bash
infra/scripts/dev-up.sh                 # build server, start containers, run 13 checks
adb reverse tcp:8443 tcp:8443           # again whenever the phone reconnects
```
Install/update the app: Android Studio **Run ▶**, or
`./gradlew :app:assembleDebug && adb install -r app/build/outputs/apk/debug/app-debug.apk`

## Create the admin account (first time)
1. Setup code: `cd infra && docker compose exec api cat /data/setup-code.txt`
2. App: email, password (10+ characters), setup code -> **Send verification code**
3. Code: open http://127.0.0.1:8025 on the laptop -> type it in the app -> **Confirm**
4. You're signed in as **admin**. **Check session** proves the token + certificate pairing.

## Try the invite + approval flow
1. As admin: **Send invite** to `someone@mail.com`, "Reports to me". The email is in Mailpit.
2. Open the link from the email on the phone:
   `adb shell "am start -a android.intent.action.VIEW -d '<link>'"` -> **Trust and add account**.
3. In the new account: create `someone@mail.com` (no setup code) -> code from Mailpit.
   The invite is accepted automatically; "Your membership" shows ⏳ and a safety code.
4. Switch to the admin in the account bar -> **Waiting for your approval** shows someone@mail.com with
   the same safety code -> **Approve with fingerprint**.
5. Switch back: ✓ Approved: admin. Both accounts see each other as verified.

## Useful
- Logs: `cd infra && docker compose logs -f api caddy`
- DB: `cd infra && docker compose exec db psql -U securetasks -c "select email, role from users"`
- Stop: `docker compose down` (keeps data) · wipe everything: `docker compose down -v`
- Updating from a new zip: `unzip -o` over this folder from its parent. The zip never contains
  `infra/secrets/` or the wrapper files, so your CA and phone stay valid.
