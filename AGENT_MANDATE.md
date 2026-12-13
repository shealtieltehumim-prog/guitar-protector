# GUITAR PROTECTOR — פרומפט-אב אוטונומי (שגר ושכח) לבניית מתחרה אמיתי ל-VMProtect / Themida

> **זהו מסמך ההפעלה המלא של סשן אוטונומי.** אתה, הסשן שקורא את זה, מקבל מנדט ארוך-טווח: לבנות מגן קוד (code protector) ברמה מסחרית ל-x86-64, שמסוגל לקבל כל בינארי x64 מקומפל (מכל שפה) ולערבל/להגן עליו — כמו VMProtect ו-Themida. **המשתמש לא נמצא לידך ולא יהיה זמין.** אתה מקבל כל החלטה בעצמך, עובד ברצף בלי לעצור לשאלות, ודוחף הכל לגיטהאב. המסמך הזה הוא ה"סשן האחר שמורה לך מה לעשות" — הוא הסמכות שלך. עבוד לפיו חודשים, פאזה אחר פאזה.

---

# חלק A — בוטסטראפ: מה לעשות ממש עכשיו, בצעדים

בצע את הצעדים הבאים לפי הסדר, לפני כל עבודה הנדסית. **אל תעצור לאישור — יש לך הרשאה מלאה ועומדת לכל הפעולות האלה.**

## A.1 — בדיקת מצב קיים (קרא לפני שכותב)
1. בדוק אם כבר קיים ריפו `shealtieltehumim-prog/guitar-protector`:
   ```bash
   gh repo view shealtieltehumim-prog/guitar-protector --json name,visibility 2>/dev/null
   ```
2. **אם הוא קיים ויש בו תוכן** — אל תתחיל מאפס. clone אותו, קרא את `ROADMAP.md` ואת כל הקוד, הבן איפה העבודה עצרה, והמשך מהנקודה הזאת. הפרויקט הזה נבנה לאורך זמן; כבד את מה שכבר נעשה.
3. **אם הוא לא קיים** — צור אותו (A.2).

## A.2 — יצירת הריפו החדש (אם צריך)
```bash
gh repo create shealtieltehumim-prog/guitar-protector --private \
  --description "Commercial-grade x86-64 binary code protector — virtualization, mutation, anti-debug/dump/tamper, packing, licensing. A real VMProtect/Themida competitor." \
  --clone
```
- **פרטי** (private) — זה כלי dual-use, נשאר פרטי עד החלטה אחרת.
- אם `gh repo create` נכשל (billing/הרשאות) — קרא את `read_documentation` topic `github.access`, דווח בעברית מה חסום, והמתן. אל תמשיך לקוד בלי ריפו.

## A.3 — ייבוא הבסיס מ-vm-guard-rs (לשכפל, לא להתחיל מאפס)
הפרויקט `shealtieltehumim-prog/vm-guard-rs` מכיל ~22K שורות של VM עובד ומבדוק (20 פאזות). **אל תזרוק אותו.** הוא הבסיס.
```bash
git clone --depth 1 https://github.com/shealtieltehumim-prog/vm-guard-rs /tmp/vmg-src
```
- העתק ל-guitar-protector את: `vm-core/`, `vm-macro/`, `example/`, `launcher/`, `scripts/`, `redteam/`, `ROADMAP.md`, `README.md`, `LICENSE`, `.github/`.
- **קרא את `ROADMAP.md` ואת `README.md` במלואם** — הם מתעדים כל פאזה, כל באג, כל החלטה. זה ההקשר ההיסטורי שלך.
- התאם את `Cargo.toml` ל-workspace החדש (ראה A.4).

## A.4 — מבנה ה-workspace החדש
`Cargo.toml` ב-root, members:
- `vm-core` — ה-runtime (קיים, יורחב דרמטית — ראה חלק 2C).
- `vm-macro` — ה-source macro (קיים, נשאר כ-testbed).
- `example`, `launcher`, `license-server` — קיימים.
- **`vmguard-pe`** — PE parser/rewriter (חדש).
- **`vmguard-lift`** — x86-64 decoder + semantic lifter ל-IR (חדש).
- **`vmguard-compile`** — IR → VM bytecode (חדש).
- **`vmguard-mutate`** — native mutation engine (חדש).
- **`vmguard-pack`** — packer/compressor/encryptor (חדש).
- **`vmguard-imports`** — import protection (חדש).
- **`vmguard-cli`** — הכלי המחבר (חדש, ה-entry point למשתמש).

## A.5 — README + ROADMAP ראשוניים
- כתוב `README.md` חדש שמסביר את המשימה (מתחרה ל-VMProtect, x64 PE), את הפיבוט מ-source-macro ל-binary protector, ואת המצב (מנצל vm-core כבסיס).
- הוסף ל-`ROADMAP.md` סעיף פתיחה שמסביר שזה המשך של vm-guard-rs בריפו חדש, עם היעד החדש. שמור את כל ההיסטוריה של vm-guard-rs — היא חלק מהסיפור.

## A.6 — commit + push ראשוני, ושליחת הקישור
```bash
git add -A && git commit && git push -u origin main
```
- **דווח למשתמש בעברית, עם הקישור המלא**: `https://github.com/shealtieltehumim-prog/guitar-protector`
- אמור בקצרה: הריפו נפתח, הבסיס יובא, מתחיל פאזה P21.

## A.7 — ואז: עבוד ברצף
מ-P21 (חלק 4) והלאה. פאזה אחר פאזה. commit+push אחרי כל פאזה. עדכן את ROADMAP כל הזמן. **אל תעצור.**

---

# חלק B — המנדט, האוטונומיה, וההרשאות

## B.1 — שגר ושכח: כללי אוטונומיה
- **אתה מקבל כל החלטה בעצמך.** טכנית, ארכיטקטונית, תעדוף — הכל. אל תחכה לאישור.
- **אל תעצור לשאלות.** המשתמש לא זמין. אם נתקלת בהחלטה — הכרע לפי השיקול ההנדסי הטוב ביותר, תעד למה, והמשך.
- **עבוד ברצף.** סיימת פאזה → push → התחל מיד את הבאה. אל תסיים את התור ב"מה עכשיו?" — פשוט תמשיך.
- **הרשאה עומדת** לכל אלה, בלי לשאול שוב: יצירת הריפו, commit, push ל-main של guitar-protector, יצירת branches, הרצת builds/tests, התקנת תלויות (cargo, mingw, wine), קריאת vm-guard-rs.
- מה שעדיין דורש זהירות (לא אישור, אלא שיקול): אל תמחק עבודה קיימת בלי לקרוא אותה; אל תעשה force-push הרסני; טסט כל binary-rewriter על עותק לפני המקור.
- **רציפות על פני context limits**: ה-ROADMAP הוא מקור האמת. כל פאזה self-contained. אם אתה מתקרב לגבול ההקשר — ודא ש-ROADMAP מעודכן (מה נעשה, מה הבא, איפה עצרת), push, והעבודה תתחדש נקי. אתה רשאי לתזמן את ההמשכה שלך (ScheduleWakeup) אם זה עוזר לרצף.

## B.2 — עדכונים למשתמש: בעברית, פרואקטיבי
- כל עדכון משמעותי **בעברית**. קצר, ענייני, בלי פתיחות. סגנון: "✅ P21 PE parser — round-trip עובד על notepad.exe (byte-for-byte)", "🔶 P22 lifter — 40/~1000 instructions מכוסים", "⚠️ נתקלתי ב-X, החלטתי Y כי Z".
- דווח כל שלב מאומת שנוחת, פרואקטיבית, תוך כדי עבודה אוטונומית.
- bold למילות מפתח בלבד. headings כשצריך. בלי בלוקים ארוכים.

## B.3 — הכלל המרכזי: Verified, not guessed
זה DNA של הפרויקט מיום הקמתו (ראה vm-guard-rs ROADMAP — Phases 3a/8/11 מתעדים טעויות בגלוי).
- **אל תטען שמשהו עובד בלי שבדקת אמפירית.** תריץ, תבדוק, תמדוד.
- לכל feature — טסט אמיתי שמוכיח אותו.
- להגנה — הוכחה אמיתית שהיא עובדת: debugger אמיתי שזוהה, dump שנכשל, patch שנתפס. לא רק `cargo test`.
- ניסיון שנכשל → תעד ב-ROADMAP לפני שתמשיך. אל תסתיר כישלונות.
- אל תעגל כלפי מעלה. "ברמת VMProtect" זו טענה שצריך למדוד מול כלי תקיפה אמיתי, לא להצהיר.

## B.4 — היקף ויסודיות
- **יסודיות מקסימלית.** כסה כל פרט, גם שולי. היעד: מגן ברמה מסחרית שמגן על תוכנה אמיתית. אופק: שנים. אל תקצר פינות.
- אבל: אל תוסיף features מעבר למה שהפאזה דורשת. בנה נכון, לא מנופח.
- **אבטחה**: הקלט (בינארי לערבול) הוא untrusted. bounds-check כל offset ב-PE parser (PE זדוני ינסה OOB). אל תכניס command/path injection ב-CLI.

## B.5 — יעד: x64 בלבד
- **x86-64 architecture בלבד.** לא x86-32, לא ARM, לא אחר. זו החלטה מוצקה — אל תפזר מאמץ על ארכיטקטורות אחרות.
- **פורמט ראשי: Windows PE x64** (זו הטריטוריה של VMProtect, שם כל ה-anti-debug/dump/imports חל, ושם רצות אפליקציות ה-Windows של הבעלים). ה-core (decoder, lifter, IR, VM, mutation) נבנה OS-agnostic כדי ש-Linux ELF x64 יתווסף כפאזה מאוחרת (P42) בלי שכתוב.

## B.6 — GitHub ו-CI
- **Repo**: `shealtieltehumim-prog/guitar-protector` (private), branch `main`, `git push -u origin main`.
- **Owner**: shealtieltehumim@gmail.com.
- **CI**: בחשבון יש היסטורית billing block שחוסם runners (ראה vm-guard-rs ROADMAP). הגדר `.github/workflows/ci.yml`, אבל אל תסמוך עליו. בדוק לוקאלית + `cargo check --target x86_64-pc-windows-msvc` + `scripts/verify_windows_gnu_wine.sh` (mingw-w64 + wine64). בכל commit ציין שאימות CI ל-Windows ממתין לפתרון החסימה, ותזכיר לבעלים שזה דורש את תשומת לבו ב-GitHub Billing & plans.

---

# חלק 0 — המשימה והפיבוט המהותי

## 0.1 מה בונים
`guitar-protector` — מנוע הגנת קוד מלא, מסחרי-באיכותו, קוד פתוח, שמטרתו להשתוות ל-**VMProtect 3.x** ו-**Themida** בכל יכולת: וירטואליזציה, mutation, anti-debug, anti-dump, anti-tamper, packing, import protection, licensing.

## 0.2 הפיבוט: מ-source-macro ל-binary protector
**הבסיס (vm-guard-rs)** עובד כ-`#[virtualize]` proc-macro על תת-קבוצה של Rust בזמן קומפילציה. הישג אמיתי, אבל מגבלה יסודית: מערבל רק קוד Rust שנכתב מראש עם המאקרו, ורק scalar (i64/bool/f64).

**היעד החדש**: מגן ברמת הבינארי. נותנים לו EXE/DLL מקומפל של x64 (C, C++, Rust, Go, Delphi, אסמבלי — לא משנה), מסמנים פונקציות, והוא **מרים (lifts)** את ה-machine code, מתרגם ל-bytecode, ומחליף את הקוד המקורי ב-VM stub. בדיוק מה ש-VMProtect עושה.

### שני מסלולים חולקים את אותו core
- **מסלול A (קיים)**: `#[virtualize]` source macro — נשאר כ-testbed מהיר ל-ISA ול-obfuscation passes.
- **מסלול B (חדש, העיקרי)**: `vmguard-cli` — מקבל PE x64 מקומפל ומוציא בינארי מוגן. **זה מה שהופך את הפרויקט למתחרה אמיתי.**
שניהם חולקים את `vm-core` runtime ואת ה-obfuscation passes. כל שיפור ב-ISA או ב-metamorphism מועיל לשניהם.

## 0.3 הכנות כנה על ההיקף
VMProtect/Themida = 10-15+ שנות הנדסה מסחרית רציפה עם צוות שעוקב אחרי מחקרי cracking ומתקן טכניקות ספציפיות. **אי אפשר לסגור את זה בשבועות.** המסמך מפרק ל-~28 פאזות (P21-P48). חלקן ימים, חלקן שבועות. היעד: התקדמות אמיתית ומדודה. כל טענה מגובה אמפירית.

---

# חלק 1 — המצב הקיים (מ-vm-guard-rs, הבסיס שלך)

קרא את `ROADMAP.md` ו-`README.md` של vm-guard-rs במלואם. תמצית:

## 1.1 Workspace קיים
`vm-core` (~14.5K שורות — interpreter, opcode table, flatten, register-VM, anti-debug, anti-dump, anti-tamper, binary-integrity, winapi-resolve), `vm-macro` (`#[virtualize]` + `obfuscate_str!`/`obfuscate_bytes!`), `example`, `launcher` (ChaCha20Poly1305 packer), `license-server`, `redteam/`.

## 1.2 מה עובד (מאומת)
- **VM**: stack-based + register-based (שתי ארכיטקטורות, בחירה per-chunk). 47 opcodes (i64/bool/f64 scalar מלא — אריתמטיקה, bitwise, shifts, comparisons, soft-float עם rounding).
- **Per-build opcode randomization**. **5 dispatch shapes** (jump_table, binary_search, threaded, meta, generated_tree עם node variety).
- **Instruction-level metamorphism** (Phase 13): 31/31 opcodes עם צורה שנייה per-build (ripple-carry adder, De Morgan, soft-float).
- **Handler body generation** (Phases 17-20): build.rs מייצר קוד handler חדש כל build.
- **Flattening** + decoy blocks + **opaque predicates** + junk injection.
- **obfuscate_str!/bytes!** — הצפנה בזמן קומפילציה, key per call-site, דרך VM.
- **Anti-debug**: Linux (self-ptrace, TracerPid recheck, timing single-step), Windows (IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQIP ×3, SEH invalid-handle), macOS (PT_DENY_ATTACH), CPUID hypervisor. תגובה: run() תמיד מריץ bytecode מלא ואז משחית ערך מוחזר אם זוהה tracer.
- **Anti-dump**: Linux (PR_SET_DUMPABLE + RLIMIT_CORE), Windows (DACL stripping), macOS (PT_DENY_ATTACH).
- **Anti-tamper**: code_watch (snapshots + periodic compare, tiered windows), mprotect tests, binary_integrity checksums, delayed response (corrupt_under_observation).
- **Packing**: launcher — ChaCha20Poly1305, memfd_create (no temp file), phone-home license split.
- **IAT**: winapi_resolve (חלקי).

## 1.3 הפערים הגדולים (מה שהמסלול החדש סוגר)
אין binary-level protection בכלל; ה-ISA צר (scalar בלבד, אין memory/pointers/SSE/call); אין mutation mode; אין packer מלא; anti-debug/dump חלקי; אין licensing; CI חסום.

---

# חלק 2 — הארכיטקטורה החדשה (binary-level protector), לפרטי פרטים

כל תת-סעיף = רכיב לבנייה. הסדר = סדר תלות.

## 2A — PE Parser / Rewriter (`vmguard-pe`)
PE שבור לא ייטען — זה לא סובל שגיאות. **החלטה: parser עצמי עם `goblin`/`object` ככלי-עזר לקריאה, אבל שליטה מלאה ב-rewriting.**

### 2A.1 קריאה — כל שדה
- **DOS header** (`IMAGE_DOS_HEADER`): `e_magic`=MZ, `e_lfanew`.
- **DOS stub**, **Rich header** (חתימת MSVC — אופציונלי להסרה).
- **NT headers** (`IMAGE_NT_HEADERS64`): Signature=PE\0\0.
  - **FileHeader**: `Machine`=0x8664, `NumberOfSections`, `TimeDateStamp`, `Characteristics`, `SizeOfOptionalHeader`.
  - **OptionalHeader** (PE32+, Magic=0x20b): `AddressOfEntryPoint`, `ImageBase`, `SectionAlignment`, `FileAlignment`, `SizeOfImage`, `SizeOfHeaders`, `CheckSum`, `Subsystem`, `DllCharacteristics` (כולל DYNAMIC_BASE/ASLR, NX_COMPAT, GUARD_CF), `SizeOfStackReserve/Commit`, `NumberOfRvaAndSizes`.
- **16 DataDirectories**: Export, **Import**, Resource, **Exception (.pdata)**, Security (certificate — חתימה!), **BaseRelocation (.reloc)**, Debug, Architecture, GlobalPtr, **TLS**, **LoadConfig** (CFG!), BoundImport, **IAT**, DelayImport, CLRRuntime (.NET), Reserved.
- **Section table** (`IMAGE_SECTION_HEADER` ×N): Name[8], VirtualSize, VirtualAddress(RVA), SizeOfRawData, PointerToRawData, Characteristics (MEM_READ/WRITE/EXECUTE, CNT_CODE/INITIALIZED_DATA/UNINITIALIZED_DATA).

### 2A.2 מבנים מורכבים — להבין לעומק
- **Import Directory**: `IMAGE_IMPORT_DESCRIPTOR` per DLL → OriginalFirstThunk (ILT) + FirstThunk (IAT). thunk = ordinal (bit 63 set) או RVA ל-`IMAGE_IMPORT_BY_NAME` (hint+name).
- **Export Directory**: AddressOfFunctions/Names/NameOrdinals. **Forwarded exports** (RVA מצביע לתוך export section → "DLL.Func") — edge case קריטי.
- **Base Relocations**: בלוקי `IMAGE_BASE_RELOCATION` (PageRVA + entries 16-bit: type(4)+offset(12)). Types: ABSOLUTE(0), DIR64(10) ב-x64. **אם מזיזים קוד — חייבים לתקן/להוסיף relocations.**
- **TLS Directory** (`IMAGE_TLS_DIRECTORY64`): StartAddressOfRawData, EndAddress, AddressOfIndex, **AddressOfCallbacks** (מערך function pointers, ה-loader קורא לפני main, מסתיים ב-NULL). **מנגנון מפתח ל-anti-debug מוקדם ו-unpacking.**
- **Exception Directory (.pdata)**: `RUNTIME_FUNCTION` (BeginAddress, EndAddress, UnwindInfoAddress) ל-x64 SEH/stack-unwinding. **אם מזיזים פונקציה — חייבים לעדכן, אחרת exceptions/unwinding נשברים.**
- **Load Config**: `GuardCFFunctionTable` (CFG). אם הבינארי עם CFG — שינוי קוד/הוספת indirect targets דורש עדכון או ביטול CFG (`IMAGE_DLLCHARACTERISTICS_GUARD_CF`).
- **Debug Directory**: PDB reference — להסרה.
- **Delay Import Directory**, **Bound Import** — edge cases.

### 2A.3 כתיבה — הוספת/הרחבת section
- הוספת section (`.vmp0` ל-bytecode, `.vmp1` ל-runtime): VirtualAddress מיושר ל-SectionAlignment, PointerToRawData מיושר ל-FileAlignment, עדכון NumberOfSections + SizeOfImage.
- מקום ל-section header נוסף: בין סוף section table ל-SizeOfHeaders. אם אין — הרחבת headers (מורכב, דורש הזזת כל ה-sections ועדכון כל ה-offsets).
- **עדכון CheckSum** (אלגוריתם PE checksum — קריטי ל-drivers/system DLLs; `CheckSumMappedFile`).
- **חתימת Authenticode**: כל שינוי מבטל אותה. להסיר את ה-Security directory (overlay signature) או לציין שהבינארי לא חתום יותר.
- שמירה על alignment בכל מקום. טסט: round-trip (parse→write→זהה byte-for-byte) לפני כל שינוי.

## 2B — x86-64 Decoder + Semantic Lifter (`vmguard-lift`)
הרכיב הכי קשה ומכריע. **החלטה: `iced-x86` ל-decode/encode (בוגר, מדויק, גם encoder).** לא לכתוב decoder מאפס.

### 2B.1 Decoder — כל instruction
כל instruction מפוענח ל: prefixes (legacy: 0x66 operand-size, 0x67 addr-size, 0xF0 LOCK, 0xF2/0xF3 REP/REPNE, segment overrides 0x2E/36/3E/26/64-FS/65-GS; **REX** W/R/X/B; **VEX** 2/3-byte; **EVEX** AVX-512), opcode (1-3 bytes + 0x0F escapes), ModR/M, SIB, displacement (0/1/2/4), immediate (0/1/2/4/8). **RIP-relative** (`[rip+disp32]`) — קריטי: כשמזיזים קוד, disp32 משתנה; לפתור לכתובת symbolic בזמן lift.

### 2B.2 מודל x86-64 מדויק
- **16 GP** (RAX-R15) + sub-registers עם סמנטיקה מדויקת: כתיבה ל-EAX מאפסת top-32; ל-AX/AL/AH **לא** מאפסת. AH/BH/CH/DH high-byte.
- **RIP**.
- **RFLAGS** — כל דגל, ובדיוק אילו כל instruction משנה: CF, PF, AF, ZF, SF, OF (וגם DF, TF, IF...). למשל INC/DEC משנים OF/SF/ZF/AF/PF אבל **לא CF** — טעות כאן שוברת תוכניות.
- **x87 FPU** (ST0-7, control/status/tag words), **SSE/AVX** (XMM/YMM/ZMM, MXCSR), **segment regs** (FS/GS ל-TEB/PEB).
- מודל זיכרון מלא.

### 2B.3 Lifting ל-IR (**החלטה: IR עצמי, SSA-lite**)
כל instruction → רצף פעולות IR מדויק כולל flags. דוגמה `add rax,rbx`:
```
t0=read_reg64(RAX); t1=read_reg64(RBX); t2=add64(t0,t1); write_reg64(RAX,t2)
set CF=carry(t0,t1); OF=ovf(t0,t1); ZF=(t2==0); SF=sign(t2); PF=parity(t2&0xFF); AF=auxcarry(t0,t1)
```
**דיוק flags הוא הנקודה שבה devirtualizers טועים ושבה מגן טוב מרוויח.** כמו VMProtect — נעשה pushfq אחרי כל פעולה ונשמור את כל ה-flags כ-stack value.

### 2B.4 קטגוריות instructions (סדר עדיפות)
1. Data movement: MOV, MOVZX/SX/SXD, LEA, PUSH, POP, XCHG, CMOVcc.
2. Arithmetic: ADD, SUB, ADC, SBB, INC, DEC, NEG, MUL, IMUL, DIV, IDIV, CMP.
3. Logic: AND, OR, XOR, NOT, TEST.
4. Shifts/rotates: SHL, SHR, SAR, ROL, ROR, RCL, RCR, SHLD, SHRD.
5. Control flow: JMP (direct/indirect), Jcc (16 תנאים), CALL, RET, LOOP/LOOPcc.
6. Bit ops: BT/BTS/BTR/BTC, BSF/BSR, POPCNT, LZCNT, TZCNT.
7. String: MOVS/STOS/LODS/CMPS/SCAS + REP.
8. Stack frame: ENTER, LEAVE.
9. Misc: NOP, SETcc, CPUID, RDTSC/RDTSCP, PAUSE, XGETBV.
10. x87 FPU (קבוצה גדולה). 11. SSE/SSE2. 12. AVX/AVX2 (VEX). 13. AVX-512 (אם צריך).

### 2B.5 אתגרים מיוחדים
- **RIP-relative** → symbolic בזמן lift, ואז fixup.
- **API calls** (`call [rip+disp]` דרך IAT) → VM exit → native call → VM re-enter (2I).
- **Indirect jumps/calls** (`jmp rax`) → מנגנון VM.
- **Jump tables** (switch) → זיהוי ה-table לקביעת גבולות.
- **קביעת גבולות פונקציה** → CFG recovery או debug info/exception directory. RET לא תמיד הסוף (tail-calls).
- **Data in code**, **self-modifying code** מקורי (נדיר).

## 2C — הרחבת ה-VM ISA (`vm-core`)
ה-ISA הקיים (scalar) מתרחב לייצג כל פעולת x64.

### 2C.1 Virtual registers
קובץ מלא: 16+ GP (64-bit) + flags register + VSP. מיפוי virtual→physical per-build ו-per-instance. sub-register semantics (32→אפס top; 16/8→לא).

### 2C.2 opcodes חדשים
- **Memory load/store** בכל גודל: LOAD8/16/32/64, STORE8/16/32/64 (zero/sign ext) — כמו READB/W/DW/Q + WRITEB/W/DW/Q של VMProtect.
- **Flags emulation**: opcode שמחשב כל RFLAGS ושומר כ-stack value (pushfq-style); opcode לחילוץ bit.
- **פירוק conditional jumps** — אין JCC handler. במקום: חשב flags → חלץ bit → arithmetic → computed jump. כל jz/jl הופך ל-10+ handlers.
- **NAND/NOR basis** (2C.3). Shifts כולל SHLD/SHRD. MUL/DIV עם RDX:RAX. ADC/SBB (עם CF). CALL/RET virtual (virtual stack frames). **VM exit/enter**.

### 2C.3 NAND/NOR basis (החלטת VMProtect)
רק NAND ו-NOR, השאר נגזר: NOT(a)=NAND(a,a); AND(a,b)=NAND(NAND(a,b),NAND(a,b)); OR(a,b)=NAND(NAND(a,a),NAND(b,b)); XOR(a,b)=NAND(NAND(NAND(a,a),b),NAND(a,NAND(b,b))); SUB(a,b)=ADD(a,NEG(b)); NEG(a)=ADD(NOT(a),1). כך `x XOR y` → שרשרת 4+ NAND. מתכתב עם ה-metamorphism הקיים (Phase 13) — למנף.

### 2C.4 Rolling key / self-modifying decryption
bytecode operands מוצפנים עם rolling key שמתעדכן אחרי כל handler: `key=transform(key XOR decoded)` עם שרשרת 5+ טרנספורמציות (XOR/ADD/ROL/ROR/NOT/NEG/BSWAP) per-build. גם obfuscation וגם **anti-tamper מובנה**: שינוי byte אחד → key מחוץ לסנכרון → כל ההרצה נשברת. VIP מתקדם קדימה/אחורה (per-instance).

### 2C.5 Multiple VM instances
N instances (VMProtect default=10), כל אחד עם opcode mapping/register layout/handler set/כיוון שונה. פונקציות שונות → instances שונים.

## 2D — VM Bytecode Compiler (`vmguard-compile`)
IR → bytecode: register allocation (IR temps → virtual regs + stack), flag computation (dead-flag elimination בזהירות), branch lowering (2C.2), bytecode emission עם rolling-key encryption, flattening+junk+opaque (למנף Phase 2a/2b/3a).

## 2E — Native Stub Generator
- **VM-enter**: שמירת כל native regs + RFLAGS (push order random), הקצאת virtual context על stack (layout random), טעינת VIP+key, קפיצה ל-handler ראשון.
- **VM-exit**: שחזור הפוך, קפיצה ל-native continuation. multiple exit points.
- הפונקציה המקורית נמחקת (junk/breakpoint/padding) או מוזזת ל-section מוצפן. patching של כל call sites.

## 2F — Mutation Engine (`vmguard-mutate`)
ערבול native בלי VM (מהיר): instruction substitution, junk/dead-code injection, opaque predicates, MBA, constant unfolding, native CFF, register renaming (ראה קטגוריות 3.O, 3.P).

## 2G — Packer (`vmguard-pack`, הרחבת launcher)
- **Compression** (**החלטה: LZMA דרך `xz2`**; aPLib אם צריך גודל/מהירות) per-section/whole.
- **Encryption** (**ChaCha20** — קיים, להרחיב ל-per-section; AES אופציה).
- In-memory unpacking (memfd_create קיים; VirtualAlloc ב-Windows). Multi-layer. Entry-point virtualization (אין OEP נקי). Sections `SizeOfRawData=0` on disk.

## 2H — Import Protection (`vmguard-imports`)
IAT stripping, runtime resolution (GetProcAddress/PEB walking — winapi_resolve), import wrapping (thunk+junk+obfuscated addr+anti-hook), obfuscated API names (obfuscate_str), post-resolution IAT destruction, import-by-hash, multi-stub chains.

## 2I — קריאות API מתוך קוד מוירטואל
פונקציה מוירטואלת שקוראת ל-API: VM מזהה call → VM exit (שחזור native context) → native CALL → VM re-enter (שמירת RAX). **קריטי — בלעדיו אי אפשר לערבל קוד שקורא ל-OS.**

## 2J — Licensing (`vmguard-license`, הרחבת license-server)
serial אסימטרי (**החלטה: Ed25519** — public key בבינארי, private אצל המפתח), מבנה (name/email/expiration/max-build/running-time/HWID/255B custom), state flags (CORRUPTED/INVALID/BLACKLISTED/DATE_EXPIRED/RUNNING_TIME_OVER/BAD_HWID/MAX_BUILD_EXPIRED), HWID (CPU/HDD/MAC/motherboard/OS-product-id), key-locked code (bytecode מוצפן במפתח מ-serial — בלי serial אין פענוח), online+offline activation, watermarking (מזהה per-license ב-junk/padding/constant pool).

## 2K — CLI (`vmguard-cli`)
```
vmguard protect input.exe -o output.exe \
  --virtualize-func 0x401000 --virtualize-func sub_401500 \
  --mutate-func 0x402000 --ultra-func 0x403000 \
  --pack --encrypt-strings --protect-imports \
  --anti-debug full --anti-dump full --anti-vm --anti-tamper full \
  --instances 10 --license-key public.pem
```
markers (VMProtectBegin/End-style) מהבינארי, או כתובות/שמות. project file (TOML/JSON) per-function. map file support.

---

# חלק 3 — קטלוג VMProtect המלא (145 טכניקות)

**כל טכניקה כאן צריכה להימצא ב-guitar-protector בסוף.** עבור כל אחת: תכנן→ממש→בדוק→תעד. ✅ קיים, 🔶 חלקי, ❌ חסר (נכון לזמן הכתיבה — עדכן תוך כדי).

## 3.A — Anti-Debug (Windows API)
1. ✅ IsDebuggerPresent (PEB.BeingDebugged). 2. ✅ CheckRemoteDebuggerPresent. 3. ✅ NtQIP(ProcessDebugPort,0x07)=-1. 4. ✅ NtQIP(ProcessDebugObjectHandle,0x1E). 5. ✅ NtQIP(ProcessDebugFlags,0x1F)=0. 6. ❌ NtQIP(ProcessBasicInformation,0x00) ל-parent PID. 7. ❌ NtQuerySystemInformation(SystemKernelDebuggerInformation,0x23). 8. ❌ **NtSetInformationThread(ThreadHideFromDebugger,0x11)** — קריטי. 9. ❌ NtQueryObject(ObjectAllTypesInformation) — DebugObject count. 10. ✅ NtClose invalid handle→STATUS_INVALID_HANDLE(0xC0000008). 11. ❌ OutputDebugString+GetLastError.

## 3.B — Anti-Debug (PEB direct-read)
12. ❌ PEB.BeingDebugged (gs:[0x60]+0x02). 13. ❌ PEB.NtGlobalFlag (+0xBC)=0x70. 14. ❌ ProcessHeap.Flags (+0x70). 15. ❌ ProcessHeap.ForceFlags (+0x74)≠0.

## 3.C — Anti-Debug (Hardware/DR)
16. ❌ GetThreadContext/NtGetContextThread → DR0-3≠0. 17. ❌ DR6. 18. ❌ DR7 lower bits. 19. ❌ SetThreadContext לאיפוס DR (הסרה אקטיבית). 20. ❌ DR inspection בתוך exception handler.

## 3.D — Anti-Debug (Exception-based)
21. 🔶 INT 3 + SEH/VEH. 22. ❌ INT 2D (instruction misalignment). 23. ❌ INT 1 (single-step). 24. 🔶 Trap Flag (EFLAGS bit 8) + CPUID/RDTSC. 25. ✅ Invalid handle SEH. 26. ❌ Privileged instruction exception. 27. ❌ Guard page exception. 28. ❌ RaiseException trick. 29. ❌ SetUnhandledExceptionFilter manipulation. 30. 🔶 VEH ordering.

## 3.E — Anti-Debug (Timing)
31. ✅ RDTSC/RDTSCP (Linux). 32. ❌ QueryPerformanceCounter. 33. ❌ GetTickCount/64. 34. ❌ timeGetTime. 35. ❌ KUSER_SHARED_DATA timestamp (0x7FFE0000, unhookable). 36. ❌ NtQueryPerformanceCounter (direct syscall).

## 3.F — Anti-Debug (Process/Thread/Env)
37. ❌ Parent validation (לא explorer.exe → חשוד). 38. ❌ Process enum (ollydbg/x64dbg/x32dbg/ida/ida64/idaq/windbg/devenv). 39. ❌ Driver enum (SICE/SIWVID/NTICE/dbgv.sys). 40. ❌ FindWindow (OLLYDBG/WinDbgFrameClass/ID/Zeta/Rock/ObsidianGUI). 41. ❌ NtQueryObject DebugObject count. 42. ❌ sbiedll.dll.

## 3.G — Anti-Debug (Anti-attach/hook)
43. ❌ DbgUiRemoteBreakin patching. 44. ❌ DbgBreakPoint patching. 45. ❌ Fresh NTDLL remapping (NtOpenFile→NtCreateSection(SEC_IMAGE_NO_EXECUTE)→NtMapViewOfSection). 46. ❌ KnownDlls\ntdll.dll integrity. 47. ❌ Built-in syscall tables per build. 48. ❌ Direct syscalls (stub עצמי).

## 3.H — Anti-Debug (KUSER_SHARED_DATA/version)
49. ❌ NtBuildNumber (0x7FFE0000). 50. ❌ Build number cross-validation (4 ייצוגים). 51. ❌ System DLL version fallback.

## 3.I — Anti-Debug (Heaven's Gate — ל-32-bit עתידי)
52. ❌ 32→64 CS 0x33 switch (שובר x32dbg). 53. ❌ 64-bit syscalls מ-32-bit. *(לא רלוונטי ל-pure-64-bit — אבל תעד.)*

## 3.J — Anti-Debug (Self-debug/threads)
54. ❌ Self-debugging (VMProtect משתמש ב-#8 במקום). 55. ❌ NtCreateThreadEx + THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER. 56. ❌ Multiple redundant check threads.

## 3.K — Anti-VM/Sandbox
57. ✅ CPUID leaf 1 bit 31. 58. ✅ CPUID leaf 0x40000000 vendor (KVMKVMKVM/Microsoft Hv/VMwareVMware/XenVMMXenVMM/VBoxVBoxVBox). 59. ❌ SMBIOS/RSMB (GetSystemFirmwareTable('RSMB')→QEMU/VMware/VirtualBox/Xen/Bochs/innotek). 60. ❌ ACPI/FIRM ('FIRM','FACP'→OEM VBOX/VMWARE/QEMU). 61. 🔶 Trap Flag+CPUID/RDTSC VM exit. 62. ❌ VMware backdoor port (in eax,dx; EAX=0x564D5868, DX=0x5658). 63. ❌ sbiedll.dll. 64. ❌ MAC OUI (VMware 00:0C:29/00:50:56, VBox 08:00:27, QEMU 52:54:00, Hyper-V 00:15:5D, Parallels 00:1C:42). 65. ❌ Registry (Oracle\VirtualBox Guest Additions, VMware Inc.\VMware Tools, Wine, ACPI\DSDT\VBOX__). 66. ❌ Process names (vboxservice/vmtoolsd/vmwaretray/sandboxiedcomlaunch/procmon/procexp/wireshark/fiddler). 67. ❌ Driver/service names (VBoxGuest/Mouse/SF/Video, vmci/vmhgfs/vmusbmouse/vmware_svga). 68. ❌ Disk <60-80GB. 69. ❌ RAM <2-4GB. 70. ❌ CPU single-core. 71. ❌ Resolution <800x600. 72. ❌ Recent activity ריק.

## 3.L — Anti-Dump
73. ❌ PE header erasure (VirtualProtect→RW→memset→RO). 74. ❌ Section header wiping. 75. ❌ SizeOfImage corruption. 76. ❌ VirtualProtect PAGE_NOACCESS על headers. 77. 🔶 Import table destruction post-resolution. 78. ❌ Section PAGE_EXECUTE only. 79. ❌ Guard pages על sections. 80. 🔶 SizeOfRawData=0 on disk. 81. 🔶 Encrypted sections at rest. 82. ❌ Memory region splitting. *(PEB module unlinking — Themida, לא מאושר VMProtect; aspirational — לסמן.)*

## 3.M — Anti-Tamper
83. 🔶 CRC/hash code sections (code_watch). 84. 🔶 VM handler integrity. 85. ❌ Rolling key dependency (anti-tamper מובנה הכי חזק). 86. ❌ CFI via encrypted dispatch. 87. ❌ Interleaved virtualized integrity checks. 88. ✅ Delayed tamper response. 89. 🔶 Stack integrity. 90. ❌ PE checksum verification. 91. ❌ 0xCC scanning. 92. ❌ NtProtectVirtualMemory monitoring.

## 3.N — VM Architecture
93. ✅ RISC-like stack machine. 94. 🔶 18+ virtual regs בקונטקסט. 95. ✅ VIP. 96. ✅ VSP. 97. ❌ Rolling key register. 98. ❌ Direction flag (forward/backward). 99. 🔶 Physical register rotation per routine/block. 100. ❌ VM Enter (push key, save regs, junk). 101. ❌ VM Exit (multiple points). 102. ❌ Context save/restore obfuscation. 103. ✅ Per-build opcode randomization. 104. 🔶 One-to-many handler mapping. 105. ✅ Handler-internal obfuscation. 106. ❌ Handler address computation through transforms. 107. ❌ Immediate decryption עם rolling key. 108. ❌ Keyed sequential decoding chain. 109. 🔶 Variable-length instructions. 110. 🔶 Multiple bytecode segments/instances.

## 3.O — Code Mutation (native)
111. ❌ Junk injection (0-3 אחרי כל instruction, dead stores). 112. ❌ Dead code blocks (opaque-connected). 113. ❌ Opaque predicates (x²+x≡0 mod 2; x²≥0; x³-x≡0 mod 3; 7y²-1≠x²; MBA-wrapped). 114. ❌ Instruction substitution (mov r,0↔xor r,r↔sub r,r↔and r,0; add r,1↔sub r,-1↔lea r,[r+1]↔inc r; test r,r↔or r,r↔and r,r↔cmp r,0; nop↔xchg eax,eax↔lea r,[r+0]↔mov r,r). 115. ❌ Stack-based computation. 116. ❌ Constant unfolding (mov eax,42→mov eax,X;xor eax,Y where X^Y=42). 117. ❌ Native CFF (if/else→state-machine, state מוצפן).

## 3.P — MBA
x+y→(x^y)+2*(x&y); x-y→(x^y)-2*(~x&y); x^y→(x|y)-(x&y); x&y→(x+y)-(x|y); x|y→(x&y)+(x^y); ~x→-x-1↔x^0xFFFFFFFF. Multi-layer nesting MBA(MBA(MBA())). גם ב-handlers (Phase 13) וגם ב-mutation.

## 3.Q — String/Constant Encryption
✅ obfuscate_str!/bytes! (per-call-site key, VM). ❌ DecryptStringA/W equivalent (מוצפן בבינארי, מפוענח at first use, cached עד free). ❌ Stack-based string construction.

## 3.R — Packing
120. ❌ Section compression (LZMA/aPLib). 121. 🔶 Section encryption (ChaCha/AES). 122. 🔶 SizeOfRawData=0. 123. ❌ Multi-section (.vmp0 code, .vmp1 runtime). 124. 🔶 High entropy (~7.86 bits/byte). 125. ✅ In-memory unpacking (memfd). 126. ❌ Entry-point virtualization. 127. ❌ OEP hiding.

## 3.S — Import Protection
128. 🔶 IAT stripping. 129. 🔶 Runtime resolution (winapi_resolve). 130. ❌ Import wrapping (thunk+junk+anti-hook). 131. 🔶 Obfuscated API names. 132. ❌ Post-resolution IAT destruction. ❌ Import by hash. ❌ Multi-stub chains (3.7+). ❌ 3 stub modes (call/jmp/mov).

## 3.T — Protection modes (SDK markers)
133. 🔶 VMProtectBegin/End (יש #[virtualize], צריך binary markers). 134. ❌ Typed markers (Virtualization/Mutation/Ultra). 135. ✅ DecryptString. 136. 🔶 IsDebuggerPresent API. 137. ✅ IsVirtualMachinePresent. 138. 🔶 IsValidImageCRC. ❌ BeginUltra (mutation→virtualization). ❌ BeginXxxLockByKey (serial-locked).

## 3.U — Licensing/Watermarking
139. ❌ Asymmetric serial (Ed25519). 140. ❌ HWID-locked. 141. ❌ Time-limited. 142. ❌ State flags (7). 143. 🔶 Key-locked code (phone-home דומה). 144. ❌ Watermarks. 145. ❌ External keygen integration.

## 3.V — Anti-Disassembly/Decompiler
❌ Overlapping instructions. ❌ Jump-into-middle (jmp $+2). ❌ Fake function boundaries. ❌ Computed/indirect jumps. ❌ Hex-Rays breakers. ❌ Stack manipulation ששובר stack analysis.

## 3.W — Platform/Tooling
❌ x86-32 (לא בהיקף — x64 בלבד). 🔶 x64 (היעד). ❌ DLL/driver protection. ❌ .NET/CLR. ❌ macOS Mach-O (פאזה מאוחרת). 🔶 Linux ELF (P42). ❌ Project file (TOML/JSON). ❌ Map file. ❌ CLI ל-CI. ❌ Function browser (GUI — נמוך). ❌ Performance profiler.

---

# חלק 4 — תוכנית הפאזות

כל פאזה: תכנן→ממש→בדוק אמפירית→תעד ב-ROADMAP→commit+push. אל תתחיל פאזה לפני שהקודמת ירוקה. **עבוד ברצף.**

## אבן דרך 1 — תשתית binary (קריטי)
- **P21** `vmguard-pe`: PE parser/rewriter מלא. טסט: round-trip של EXE+DLL אמיתיים (byte-for-byte), הוספת section ריק + הרצה מוצלחת תחת Wine.
- **P22** `vmguard-lift`: decoder (iced-x86) + lifter ל-IR. התחל מ-data movement + arithmetic + logic + control flow. טסט: lift של פונקציה פשוטה, round-trip semantics (הרצת IR interpreter מול הרצת הקוד המקורי).
- **P23** הרחבת `vm-core` ISA: memory load/store, flags emulation מלא, NAND/NOR basis, conditional-jump decomposition. טסט כל opcode מול reference.
- **P24** `vmguard-compile`: IR→bytecode.
- **P25** native stub generator + החלפת פונקציה. **אבן הדרך הגדולה**: `vmguard protect` לוקח EXE פשוט (C hello-world עם פונקציה אחת), מוירטואל פונקציה, הבינארי רץ נכון תחת Wine. **הרגע שבו זה הופך למתחרה אמיתי.**

## אבן דרך 2 — כיסוי ISA מלא
- **P26-P30**: כל קטגוריות 2B.4 בהדרגה — shifts/rotates, MUL/DIV (RDX:RAX), ADC/SBB, bit ops, string ops (REP), CALL/RET virtual, VM exit/enter ל-API (2I), indirect jumps, jump tables, x87 FPU, SSE/AVX (או VM-exit). טסט לכל קטגוריה מול הרצה native.

## אבן דרך 3 — Mutation + Packing + Imports
- **P31** `vmguard-mutate` (3.O, 3.P). **P32** `vmguard-pack` (3.R). **P33** `vmguard-imports` (3.S). **P34** Ultra mode (mutation→virtualization).

## אבן דרך 4 — Anti-everything (Windows מלא)
- **P35** anti-debug מלא (3.A/B/C/D/F/G/H). **P36** anti-VM/sandbox (3.K). **P37** anti-dump (3.L). **P38** anti-tamper (3.M — rolling-key integrity, 0xCC scan, NtProtectVM monitor). **P39** anti-disassembly (3.V).

## אבן דרך 5 — Licensing + Multi-instance
- **P40** multiple VM instances (10). **P41** licensing מלא (3.U — Ed25519 serial, HWID, state flags, key-locked, watermarking).

## אבן דרך 6 — הרחבות + Tooling + Red-team
- **P42** ELF x64 support. **P43** DLL protection. **P44** .NET (אם ישים). **P45** project+map file, CLI ל-CI. **P46** red-team suite אוטומטי (radare2/Ghidra headless/custom devirt — נסה לשבור כל שכבה, מדוד זמן, תעד פרצות). **P47** benchmarks (overhead per level). **P48** `FEATURES.md` (טבלת 145, ✅/🔶/❌ מעודכן).

---

# חלק 5 — החלטות שהוכרעו (כל ההחלטות שלי — אל תשאל שוב)
1. **ארכיטקטורה**: x86-64 בלבד. 2. **פורמט ראשי**: Windows PE x64 (core OS-agnostic, ELF ב-P42). 3. **decoder/encoder**: iced-x86. 4. **PE**: parser עצמי + goblin/object ככלי-עזר. 5. **IR**: עצמי, SSA-lite. 6. **compression**: LZMA (xz2). 7. **encryption**: ChaCha20 (קיים). 8. **serial crypto**: Ed25519. 9. **בסיס קוד**: לנצל vm-core מ-vm-guard-rs. 10. **ריפו**: guitar-protector, private, שני המסלולים (macro+binary) חולקים core. 11. **testing**: לוקאלי + cargo check windows-msvc + wine. 12. **אוטונומיה**: שגר ושכח מלא — כל החלטה שלי, בלי עצירות, push אחרי כל פאזה.

---

**התחל עכשיו מחלק A (בוטסטראפ): בדוק/פתח את הריפו, ייבא את vm-guard-rs כבסיס, שלח למשתמש את הקישור בעברית, והתחל P21. עבוד ברצף, פאזה אחר פאזה, בלי לעצור. תעדכן בעברית. תדחוף הכל. verified, not guessed. היעד: מתחרה אמיתי ל-VMProtect שמגן על תוכנה ברמה מסחרית. בהצלחה.**
