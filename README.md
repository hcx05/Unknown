# Foothold

**滲透測試 engagement 的本機進度戰情板。** 給在打 HTB / HTB Academy / THM / OSCP 實驗或做授權滲透測試的人:記錄你列舉到的主機、服務、憑證、finding 與 flag,擋住 scope 外的目標,並根據「已開放的服務 + 你目前握有的東西」算出下一步該看什麼——而且把每一條建議指回你自己的 [Pentest-Note](https://github.com/hcx05/Pentest-Note) 筆記。

> [!info] At a glance
> - **做什麼**:把一場 engagement 的狀態整理成可查、可報告、有下一步提示的單一檔案。
> - **不做什麼**:不連線、不掃描、不執行任何攻擊指令。指令由你自己在終端機跑,結果餵回來。
> - **AI**:要接只接 Claude 訂閱(本 repo 內的 `foothold` skill),**不接 API、不需 key**。

## 為什麼

打靶場時狀態散在好幾個終端機、幾份隨手記的 txt 和腦袋裡:這台開了哪些 port、那組密碼在哪台能用、AD 網域叫什麼、哪些還沒列舉完。Foothold 把這些收進一個乾淨、可 `git diff` 的 JSON,並且:

- **Scope 閘門**——授權範圍以外的目標會被明確擋下(`foothold check` 可當 script 的前置驗證,exit 0/3)。
- **狀態感知的下一步**——有 AD 服務但還沒設網域?它會提醒;還沒有任何憑證?auth 階段的建議會先鎖著,拿到第一組帳密後自動解鎖。
- **單一來源**——Foothold 不重寫一份指令大全;每條建議帶一個 Pentest-Note 路徑,指令看你自己的筆記。

## 安裝

只用標準函式庫,Python 3.10+,沒有第三方相依。

```bash
git clone https://github.com/hcx05/Unknown.git foothold
pipx install ./foothold          # 之後直接打 `foothold`
# 或不安裝:cd foothold && foothold …
```

補全(zsh 放進 `~/.zshrc`,bash 放進 `~/.bashrc`):

```bash
eval "$(foothold completion zsh)"    # 或 bash;會補全子指令、旗標與 engagement 名稱
```

資料存放位置依序:`$FOOTHOLD_HOME` → 目前目錄已存在的 `./engagements` → `~/.local/share/foothold`。engagement 檔可能含明文憑證,**不要 commit 進公開 repo**(本 repo 的 `.gitignore` 已排除 `engagements/`)。

## 快速上手

第一次用:`foothold demo` 建一個虛構的示範 engagement,`board` / `next` / `observe` 都能馬上試。完整教學:[docs/USAGE.md](docs/USAGE.md);三種常見流程(Footprinting、Web、AD):[docs/WORKFLOWS.md](docs/WORKFLOWS.md)。

```bash
foothold new "HTB-Blog" --scope 10.10.10.0/24 --platform HTB
nmap -sCV -oX scan.xml 10.10.10.5     # 你自己跑
foothold import scan.xml
foothold next                # 下一步建議 + 缺口提醒

foothold set domain inlanefreight.local
foothold cred svc_sql 'Pass123' --kind password
foothold cred htb-student 'given_pw' --source given   # 題目給的帳號,writeup 會放在「授權帳號」
foothold finding "SMB anonymous read" --severity medium --host 10.10.10.5
foothold flag user 'HTB{...}'

foothold report --out report.md   # 密碼/flag 預設遮蔽
foothold status
```

HTB Academy 的一節(題目 → 列舉 → 答題 → writeup):

```bash
foothold new "Footprinting-SMB" --scope 10.129.0.0/16 --platform "HTB Academy"
foothold question import q.txt        # 題目區整段複製存檔;變成 Q1、Q2…
foothold import scan.nmap smbmap.txt rpc.txt   # 一次匯入多個工具輸出(自動辨識)
foothold next                          # 題目提到的服務排最前面
foothold flag Q1 '<答案>'
foothold cmds import ~/.zsh_history    # writeup 用你真的打過的指令
foothold writeup --out writeup.md      # 答案表、偵察、步驟、攻擊鏈、防禦的骨架
```

## 指令

| 指令 | 作用 |
|---|---|
| `new <name> [--scope … --platform --domain --attacker-ip]` | 建立 engagement 並設為目前 |
| `use <name>` / `list` | 切換 / 列出 engagements |
| `scope add\|rm <值…>` | 管理授權範圍 |
| `set domain\|attacker_ip\|platform <值>` | 設定欄位 |
| `brief [--json]` | 一頁現況給 Claude 讀(skill 對話開始先跑;秘密遮蔽);`--json` 輸出結構化版 |
| `import <file…> [--url BASE] [--dry-run]` | 匯入工具輸出,**依內容自動辨識**(30 多種:nmap、RustScan、Web 目錄/vhost/子網域掃描、WhatWeb、WPScan、NetExec、smbmap、rpcclient、RID 列舉、LDAP、BloodHound、ldapdomaindump、enum4linux-ng、kerbrute、SNMP/NFS/DNS 列舉、hydra 與 Metasploit 登入結果、Responder、Nuclei、mimikatz、各種雜湊與 hashcat potfile…,完整清單見 [USAGE](docs/USAGE.md#認得哪些輸出));一次可給多個檔;`--dry-run` 只顯示會匯入什麼 |
| `watch <dir> [--interval 5] [--once]` | 監看資料夾,新檔/改過的檔自動匯入(只讀檔,不執行工具;寫到一半的檔下次再試) |
| `import-web` / `import-nxc` | 指定格式的匯入(通常直接用 `import` 即可)。Web: feroxbuster / gobuster dir / ffuf JSON;有線索的路徑(`.git`、`wp-`、API…)會指向筆記 |
| `cred <user> [secret] [--kind --domain --source]` | 記錄憑證 |
| `creds [--kind K] [--uncracked] [--reveal] [--export DIR]` | 列出憑證(預設遮蔽);`--uncracked` 只列還沒破出明文的雜湊;`--export` 依類型寫成雜湊檔(0600、不覆蓋)給你離線破解 |
| `finding <title> [--severity --host --detail]` | 記錄 finding |
| `flag <label> <value>` / `note <text…> [--host IP]` | 記 flag / 時間線筆記(可綁主機) |
| `question [add/rm] <題目…>` / `question import <檔/->` | HTB Academy 題目登錄與進度(`import` 直接吃頁面上複製的題目區);答案用 `flag Q2 <答案>`,`next` 會把題目提到的服務排前面 |
| `serve [--port 8765] [--refresh 5]` | 本機唯讀網頁看板(只綁 127.0.0.1,密碼遮蔽) |
| `local <host> <file\|->` | 本機提權線索:讀你存下的 `id`/`sudo -l`/`getcap`/SUID 清單/`whoami /priv`/`/groups` 輸出,對應到 05-Privilege-Escalation 筆記 |
| `cmds [import <history>/clear] [--host IP]` | 匯入 shell 歷史(zsh/bash/fish,只收碰到 scope 目標且有時間戳的),writeup 依步驟填入指令 |
| `users [add/rm] [名稱…] [--plain]` | 帳號名稱清單(NetExec `--users`、kerbrute、BloodHound、enum4linux-ng 自動收集;不含密碼;`--tag asrep\|spn`) |
| `show <host>` [--scripts] | 單機詳情:服務與檢查項進度、NSE 輸出、路徑、可用憑證、finding、主機筆記(可用主機名) |
| `rm cred\|finding\|flag\|host\|undone <key>` | 刪除一筆(刪主機會連帶清掉 done、樞紐、可用標記);`undo` 可復原 |
| `edit-finding <id> [--title --severity --host --detail --evidence]` | 修改 finding |
| `done <host> <service> <topic>` | 把某檢查項標記完成(不再出現在建議) |
| `next [--host --all --limit --flat]` | 下一步建議,依主機→階段分組並附 `done` 參數(`--all` 連鎖住的也列) |
| `report [--out --reveal --format md\|html]` | 產生 Markdown 或單檔離線 HTML 報告(`--out x.html` 自動選 HTML) |
| `observe [--accept N\|all] [--dismiss N]` | 從已存掃描輸出找設定問題(SMB 簽章、FTP 匿名、.git)與情報(憑證主機名、AD 網域),以及網域層級問題(不需預驗證帳號、無鎖定、密碼過短、無限制委派);只提議,接受才寫入 |
| `export <dir> [--reveal]` | 匯出 Obsidian 資料夾;放進 Pentest-Note vault,`[[...]]` 直接連到你的筆記 |
| `vault <cpts-prep-vault> [--reveal]` | 填 cpts-prep-vault 的 Exam:`Exam/Targets/`、`Exam/Findings/` 各一篇筆記(frontmatter 和範本相同,Targets.base、Findings.base 直接列出),`Exam/Foothold/` 放憑證表與 Reuse Matrix、flag 表、網段圖(Network Map.canvas);你改過的檔一律不覆寫 |
| `writeup [--out --reveal --force]` | 依 HTB-Academy writeup 版型產生骨架:答案表、偵察、由時間線里程碑生成的步驟、攻擊鏈、防禦(依 finding 自動帶修補建議);不覆蓋已存在檔案 |
| `undo [--list]` | 還原上一次存檔前的狀態(每次有變動才自動快照,保留最近 20 版,可連續還原) |
| `stats [--platform HTB]` | 跨所有 engagement 的學習統計:到第一組憑證/flag/管理員的中位耗時、最常見服務與 finding、題目進度、用過的提權線索、破解類型 |
| `timer [start --hours N\|stop]` | 考試模式計時;board/status/next 顯示剩餘時間,剩不到一成會提醒收尾 |
| `status` | 摘要 |
| `board [--live --interval 3]` | 一頁總覽:頂部狀態行(已拿下幾台、網域是否淪陷)、主機 × 服務進度條、網段、憑證可用矩陣、密碼重用;`--live` 定時重繪,適合 tmux 側欄 |
| `search <字串> [--secrets]` | 跨主機/服務/NSE 輸出/路徑/憑證使用者/finding/時間線搜尋;密碼與 flag 預設不搜 |
| `cred-valid <id> <host> <service> [--remove\|--failed]` | 記錄憑證在哪台哪個服務可用/無效(限 scope 內);`next` 會列出還沒試過的重用目標 |
| `pivot [add\|rm <host> <CIDR> --via 方式]` | 網段與樞紐;只能指向 scope 內網段 |
| `notes [--root PATH] [-v]` | 檢查建議指向的 Pentest-Note 筆記都存在(exit 0/4;自動找 `$FOOTHOLD_NOTES` 或隔壁 `../Pentest-Note`) |
| `hosts [--with-domain]` | 印出 `/etc/hosts` 行(只印不寫):`foothold hosts \| sudo tee -a /etc/hosts` |
| `targets [--port N\|--scope]` | 印出 scope 內主機 IP,給 `nmap -iL -` 等工具 |
| `rename <old> <new>` | 改名 |
| `archive [name] [--list\|--restore 檔名]` | 封存成 tar.gz(驗證後才移除原資料夾)/還原(拒絕含路徑跳脫的封存檔) |
| `doctor` | 健檢:JSON、scope 合理性、快照、Pentest-Note 連結、`.gitignore` 是否排除 engagements(exit 2 = 有嚴重問題) |
| `check <target>` | scope 閘門,exit 0=在範圍內 / 3=不在 |
| `demo [--force]` | 建立虛構的 demo-lab 示範資料(所有匯入器都跑過一次) |
| `completion bash\|zsh` | 印出 shell 補全腳本:`eval "$(foothold completion zsh)"` |

所有指令都吃 `-e <name>` 指定 engagement 而不改變目前選定的。

## 和你的其他工具搭配

- **tmux**:一個 pane 跑 `foothold watch ./scans`,另一個跑 `foothold board --live`;掃描檔一落地,看板就更新。

- **Pentest-Note**:建議的 `→ 03-Services/SMB.md` 就是那個 repo 的相對路徑。把兩個 repo 放旁邊,照著走。
- **Claude Code**:本 repo 內的 `.claude/skills/foothold` 讓 Claude(訂閱,非 API)直接幫你記狀態、講下一步、出報告。對話即可,不用背指令。

## 設計與安全

- 純狀態函式:`advisor` 不碰網路、不執行東西;要不要、怎麼打由操作者決定。
- 工具改版導致格式變動:依內容辨識、偏好機器可讀格式,認得卻解析不出東西時會提醒,見 [docs/FORMATS.md](docs/FORMATS.md)。
- 掃描輸出(banner、script、網頁)一律當**資料**存放,不當指令執行;nmap XML 匯入會拒絕含實體宣告(entity)的檔案。
- 報告預設遮蔽密碼、雜湊與 flag,方便分享;`--reveal` 才出明文。
- Markdown/HTML 輸出都會跳脫目標回傳的字串:惡意 banner 撐不壞表格、也注入不了標記或腳本。
- 空 scope = 什麼都不授權。
- engagement 檔、快照、封存與 `--reveal` 產出的檔案都以 0600 寫入(目錄 0700),同機其他使用者讀不到。

## 法律

只對你有**明確書面授權**的系統使用(你自己的實驗室、靶場、或授權範圍內的 engagement)。未授權存取違法。本工具本身不執行任何攻擊,只整理你自己的紀錄。

## 開發

CI(GitHub Actions)在 Python 3.10–3.13 跑 ruff 與 pytest。

```bash
python -m pytest -q
```

結構:`foothold/store.py`(狀態與持久化)、`nmap.py`(解析/合併)、`kb.py`(服務→筆記對照)、`advisor.py`(下一步)、`report.py`(Markdown)、`cli.py`(介面)。路線圖見 [docs/ROADMAP.md](docs/ROADMAP.md)。
