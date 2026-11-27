# Foothold 路線圖

排程 session 每小時挑「下一個最有價值」的項目做完、跑 `pytest`、commit 並 push。
做完一項就勾掉並補一行日期;新想到的放進待辦。

## 已完成

- [x] 核心狀態模型與 JSON 持久化(`store.py`):hosts / services / creds / findings / flags / timeline / done,原子寫入、schema 版本。(2026-11-28)
- [x] Scope 閘門:CIDR / 萬用網域 / hostname;空 scope 拒絕一切;`check` 給 exit code。(2026-11-28)
- [x] nmap 解析:XML 與 greppable,拒絕 XML entity,合併不重複。(2026-11-28)
- [x] 服務→Pentest-Note 對照表 `kb.py`(17 種服務)。(2026-11-28)
- [x] 狀態感知的下一步引擎 `advisor.py`:auth 階段依憑證/網域解鎖,缺口提醒。(2026-11-28)
- [x] Markdown 報告,密碼/flag 預設遮蔽。(2026-11-28)
- [x] CLI 全指令 + 22 項測試。(2026-11-28)
- [x] Claude 訂閱 skill(非 API)。(2026-11-28)
- [x] `board` 一頁總覽:主機 × 服務進度條、已拿下主機標記。(2026-11-28)
- [x] 憑證可用矩陣:`cred-valid <id> <host> <service>`(scope 檢查),board 與報告都會出表。(2026-11-28)
- [x] Topic 級精確筆記(vhost、CMS、AS-REP、Kerberoasting、LDAP…)與 `notes` 連結檢查;目前對真實 Pentest-Note 23/23 存在。(2026-11-28)
- [x] 單檔離線 HTML 報告:CSP 鎖死、無外部資源、所有目標資料跳脫(防報告本身被 XSS)、亮暗主題。`report --out x.html`。(2026-11-28)
- [x] `import-web`:feroxbuster / gobuster dir / ffuf JSON;scope 檢查、vhost 對應、去重;路徑線索(.git、WordPress、API、上傳、檔案參數、備份檔…)指向筆記。(2026-11-28)
- [x] `next` 依主機 → 階段分組,每條附可直接貼上的 `done` 參數;`--flat` 保留舊格式。(2026-11-28)
- [x] `export`:Obsidian 資料夾(README、hosts/<ip>.md、creds、timeline),Pentest-Note 版型、vault 根 wikilink、表格內跳脫 pipe、勾選框同步 done、只清自己產生的舊主機檔。(2026-11-28)
- [x] Markdown 輸出硬化:banner/路徑/標題中的 `|`、反引號、換行、HTML 不會撐壞表格或注入標記(`mdsafe.py`)。(2026-11-28)
- [x] `observe`:從已存 NSE 輸出決定性找出 SMB 簽章未強制、FTP 匿名、.git 暴露,以及 TLS 憑證主機名、AD 網域;只提議,`--accept/--dismiss` 才寫入;`next` 會提醒。(2026-11-28)
- [x] `import-nxc`:NetExec/CrackMapExec 輸出;`[+]` 成為憑證並標記 `ip:協定` 可用、Pwn3d! 記為管理員里程碑;`[*]` 帶入主機名/網域/SMB 簽章(餵給 observe);去 ANSI、驗證值、scope 檢查、可重複匯入。(2026-11-28)
- [x] 可安裝 0.2.0:`pipx install .`、XDG 資料目錄、CHANGELOG、skill 全指令。(2026-11-28)
- [x] `observe` 規則擴充:SNMP 預設 community、Redis/MongoDB 未認證、NFS 任意主機匯出、HTTP 危險方法(規則表 `SIMPLE_RULES`,好加新規則)。匿名 LDAP rootDSE 在 AD 屬正常行為,刻意不報。(2026-11-28)
- [x] 網段與樞紐:`pivot add <host> <CIDR> --via`(主機與網段都必須在 scope 內)、依網段分組、內網尚無主機時提醒;憑證重用建議(已驗證憑證在其他同類服務主機還沒試過)與 `cred-valid --failed`;board/報告/HTML/Obsidian 都有對應區塊;筆記參照集中在 `links.py`(32/32 存在)。(2026-11-28)
- [x] 統一 `import`(依內容自動辨識五種格式)與 `watch <dir>`(sha256 指紋去重、寫到一半的檔下次重試、50MB 上限)。(2026-11-28)
- [x] `writeup`:HTB-Academy 版型骨架;時間線里程碑→步驟與攻擊鏈;finding→防禦建議;`--source given` 帳號放入標頭;不覆蓋既有檔。skill 說明如何補敘事。(2026-11-28)
- [x] 自動快照 + `undo`:有變動才快照、保留 20 版、可連續還原、拒絕還原損壞快照;內容沒變不重寫檔案。(2026-11-28)
- [x] 考試模式 `timer`:截止時間、剩餘時間顯示於 board/status/next、剩一成提醒、時間到標示。(2026-11-28)
- [x] `completion bash|zsh`:由 argparse 自動產生,補全子指令、旗標、engagement 名稱(`list --plain`)。(2026-11-28)
- [x] `hosts`(/etc/hosts 行,驗證主機名、只印不寫)與 `targets`(scope 內 IP、可依 port 篩)。(2026-11-28)
- [x] `board --live`(tmux 側欄)與 `search`(秘密預設不搜)。(2026-11-28)
- [x] `rename`、`archive`/`--restore`(先驗證封存再刪、還原拒絕路徑跳脫)、`doctor` 健檢(含「engagements 沒被 gitignore」的憑證外洩防呆)。(2026-11-28)
- [x] 審查修正:`new` 同名覆蓋(資料遺失)、`use` 顯示名、scope 格式驗證、`done` 驗證、`cred-valid` 主機名正規化、損壞 JSON 提示、空 scope 時 nmap 仍匯入、URL 非法 port、scope 外主機仍出建議、NetExec 使用者名稱驗證、管線 BrokenPipe。(2026-11-28)
- [x] CI(3.10–3.13)、nmap `-oN` 解析、`demo` 示範資料、`docs/USAGE.md` 教學。(2026-11-28)
- [x] `rm`(連帶清理)/`edit-finding`/finding `--evidence`;NetBIOS 與 DNS 網域視為同一帳號(合併可用標記、與 log 順序無關、`set domain` 會回頭正規化)。(2026-11-28)
- [x] `show <host>` 單機詳情與 `note --host`(Obsidian 主機頁顯示;舊 JSON 相容)。(2026-11-28)
- [x] `stats`:跨 engagement 學習統計(由時間線算耗時)。(2026-11-28)
- [x] 檔案權限:engagement、快照、封存檔 0600、目錄 0700;`--reveal` 產出的報告/匯出/writeup 也 0600;`doctor` 會抓權限過寬的舊檔。(2026-11-28)

- [x] `question`:HTB Academy 題目登錄與進度(board、writeup 答案表依題序、未答標 TODO;報告、Obsidian 勾選清單、`stats` 也顯示)。(2026-11-28)
- [x] NetExec `--shares`:share 依登入帳號(或匿名)記到 SMB 服務,`show` 列出;`observe` 提議「SMB share 可寫」「SMB 匿名可讀 share」。(2026-11-28)
- [x] `next` 依未答題目的關鍵字(SMB、Kerberoast、NFS…)把對應服務排前面並標〔題目:…〕。(2026-11-28)
- [x] `users`:從 NetExec `--users`(新舊兩種表格)、kerbrute userenum 收集帳號名稱(不含密碼),`--plain` 一行一個;憑證的帳號一併列出。(2026-11-28)
- [x] `cmds`:匯入 shell 歷史(zsh/bash/fish),只留 scope 內、有時間戳的指令;writeup 依里程碑切段填入,nmap 類歸偵察,已知密碼遮蔽。(2026-11-28)
- [x] `local`:本機列舉輸出 → 提權線索(只對應筆記,不含利用步驟),`done <IP> local <key>`。(2026-11-28)
- [x] hashcat potfile 匯入:破解結果對回帳號(只做記錄,不破解)。(2026-11-28)
- [x] 使用者名單解鎖 AS-REP/噴灑檢查;新增密碼政策檢查項。(2026-11-28)
- [x] BloodHound users.json:帳號與 asrep/spn/disabled/admincount 標記,`next` 引用。(2026-11-28)
- [x] 密碼政策(NetExec `--pass-pol`):鎖定門檻等,`board`/`next` 顯示。(2026-11-28)
- [x] `board` 顯示提權線索數與帳號標記數。(2026-11-28)
- [x] enum4linux-ng JSON:帳號、share、密碼政策。(2026-11-28)
- [x] BloodHound computers.json:對到已知主機補 OS/FQDN 與標記。(2026-11-28)
- [x] `serve`:本機唯讀網頁看板。(2026-11-28)
- [x] Responder 擷取:NetNTLM 雜湊記為憑證,提醒破解,potfile 回填。(2026-11-28)
- [x] 網域層級觀察:不需預驗證、無鎖定、密碼過短、無限制委派。(2026-11-28)
- [x] Nuclei JSONL:結果掛服務,`observe` 提議 finding。(2026-11-28)
- [x] 報告摘要。(2026-11-28)
- [x] secretsdump / NetExec `--sam`/`--ntds` 雜湊匯入。(2026-11-28)
- [x] `creds`:憑證列表(遮蔽、`--uncracked`)。(2026-11-28)
- [x] `local` 讀 LinPEAS / WinPEAS 存檔報告。(2026-11-28)
- [x] Kerberoast / AS-REP 雜湊檔匯入(待破解清單)。(2026-11-28)
- [x] smbmap share 權限匯入。(2026-11-28)
- [x] rpcclient 帳號名單;描述欄含密碼偵測。(2026-11-28)
- [x] ldapsearch LDIF 帳號與標記。(2026-11-28)
- [x] 服務對照涵蓋 03-Services 全部筆記。(2026-11-28)
- [x] onesixtyone / showmount / dig axfr / smtp-user-enum / `net user` 匯入;`observe` 提議 SNMP 預設 community、NFS、DNS zone transfer 等 finding。(2026-11-28)
- [x] IPMI(Metasploit ipmi_dumphashes):RAKP 雜湊待破解、potfile 對回。(2026-11-28)
- [x] Metasploit `*_login` 與 hydra 成功登入:記為密碼並標記可用服務。(2026-11-28)
- [x] `question import`:貼上 HTB Academy 題目頁一次登錄全部題目,目標 IP 不在 scope 時提示。(2026-11-28)
- [x] ffuf / gobuster vhost 結果。(2026-11-28)
- [x] gobuster dns 子網域匯入(只掛到已知主機,不擴 scope)。(2026-11-28)

## 待辦(依價值排序)

- [ ] `next` 在 http-vhost 主題顯示已知 vhost。

## 不做

- 不內建掃描器、不執行攻擊指令、不連線目標。
- 不接任何 LLM API;要 AI 只透過 Claude 訂閱的 skill。
- 不重寫一份指令大全;指令的單一來源是 Pentest-Note。
