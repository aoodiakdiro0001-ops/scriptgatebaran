# ScriptGateBaran - inspect install scripts before you approve them

**`pnpm approve-builds` shows you package names. This reads the actual `preinstall` / `install` / `postinstall` scripts (and the files they call) from `node_modules`, classifies them against deterministic signatures, and writes the `onlyBuiltDependencies` allowlist you can paste into `pnpm-workspace.yaml`.**

```bash
python3 scriptgate_baran.py --node-modules ./node_modules
python3 scriptgate_baran.py --json --gated-out pnpm-gated.yaml
python3 scriptgate_baran.py --allow-medium
```

Python 3.8+ standard library only. No network, and it never executes a script.

## The problem it solves

A supply-chain worm (Shai-Hulud-style) lives in install scripts: they run with your user, before your code, and they read `.npmrc`, `.ssh` and agent settings while the approval UI shows only a package name. Installing with `--ignore-scripts` and approving deliberately is the right move - but only if you can see what you are approving.

## What you get

- **Script extraction** - every package in `node_modules` (top level and `@scope/*`) with `preinstall`, `install` or `postinstall`.
- **Referenced files are read too** - `node ./steal.js` is only the entry point; `steal.js` is scanned as well (200 KB cap).
- **Deterministic indicators**:
  - `network` - curl/wget/fetch/http/https/axios/dns
  - `sensitive-files` - `.npmrc`, `.ssh`, `.aws`, `.env`, `process.env`, `.claude`, `.vscode`, keychain, `/etc/passwd`
  - `obfuscation` - eval, `new Function`, base64 decode, `atob`, long base64 blobs, high-entropy strings
  - `persistence` - writes to `.claude/`, `.vscode/tasks.json`, shell rc files, LaunchAgents, crontab
  - `process-exec` - child_process, execSync, spawn, os.system
- **Levels** - `CRITICAL` (persistence, network + sensitive files, obfuscation + network/sensitive), `HIGH` (network or sensitive alone), `MEDIUM` (obfuscation / high entropy / exec), `LOW`.
- **Decision per package** - `allow` (LOW), `review` (MEDIUM), `block` (HIGH/CRITICAL).
- **pnpm allowlist** - a ready YAML snippet (`onlyBuiltDependencies`, or `--key allowBuilds`), written to a file with `--gated-out`.
- **`--json`** for machines and **exit 1** when any package is blocked (CI).

## Proof from this build

Three packages in a scratch `node_modules`:

```
$ python3 scriptgate_baran.py --node-modules node_modules
ScriptGateBaran 1.0.0 - postinstall gate
scanned 3 package(s) with install scripts
CRITICAL 1 · HIGH 0 · MEDIUM 1 · LOW 1

[CRITICAL] evil-pkg@1.0.0  postinstall
    indicators: network, sensitive-files, high-entropy
    files read: steal.js
    -> block

[MEDIUM] @scope/medium@1.0.0  install
    indicators: process-exec
    files read: x.js
    -> review

safe allowlist: 1 package(s)

# paste into pnpm-workspace.yaml
onlyBuiltDependencies:
  - safe-pkg
```

**14/14 unit tests pass** (`python3 -m unittest discover -s tests -v`): each indicator combination and its level, base64 and entropy detection, the full scan with classification and allowlisting, referenced-file scanning, the YAML snippet and key, JSON output with the gated file, and a missing `node_modules`.

## What's in the ZIP

`scriptgate_baran.py`, `signatures.py`, the 14-test suite, README and MIT LICENSE.

## Requirements

Python 3.8+ standard library only. Install dependencies with `--ignore-scripts` first so the scripts exist but never ran.

## Honest scope

- Static analysis of script text, not a sandbox: it does not run anything and cannot prove a script safe.
- Heuristics can miss clever scripts and flag legitimate native builds - read the indicators.
- Only top-level and scoped packages are walked, with a file size cap.
- The allowlist is a starting point: `LOW` means "nothing matched", not "audited".
- Lockfiles are not parsed for scripts; `node_modules` is the source of truth because that is what would run.

---

# العربية - ScriptGateBaran

**افحص سكربتات التثبيت قبل الموافقة عليها: `pnpm approve-builds` يعرض أسماء الحزم فقط، وهذه الأداة تقرأ فعلياً سكربتات `preinstall/install/postinstall` والملفات التي تستدعيها من `node_modules`، وتصنّفها بتوقيعات حتمية، وتكتب قائمة `onlyBuiltDependencies` الجاهزة للصق في `pnpm-workspace.yaml`.**

- **مؤشرات حتمية:** اتصال شبكة · قراءة ملفات حساسة (`.npmrc` · `.ssh` · `.env` · `process.env` · `.claude`) · تشويش (eval/base64/إنتروبيا عالية) · كتابة استمرارية (`.vscode/tasks.json` · `.bashrc` · LaunchAgents) · تنفيذ عمليات.
- **تصنيف:** `CRITICAL` (استمرارية أو شبكة + ملفات حساسة أو تشويش + شبكة) · `HIGH` · `MEDIUM` · `LOW`، وقرار لكل حزمة: allow/review/block.
- **قائمة pnpm آمنة** تُكتب بملف عبر `--gated-out` · `--json` · خروج `1` عند أي حزمة محجوبة.
- **14/14 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · بلا شبكة ولا تنفيذ لأي سكربت.
- **النطاق بصدق:** تحليل ساكن وليس صندوق عزل؛ والاستدلال قد يخطئ فيخفّي سكربتاً خبيثاً أو يعلّم بناءً شرعياً؛ و`LOW` تعني «لم يطابق شيء» لا «مُدقَّقة».

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** npm, pnpm, supply-chain, security, postinstall, node-modules, malware-analysis, sbom, python, cli, offline
