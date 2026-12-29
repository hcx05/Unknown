# Foothold 使用教學

先講結論:**掃描你自己跑,結果丟進 `foothold import`(或讓 `watch` 自動吃),然後照 `next` 走、做完就 `done`,最後 `writeup` / `report` 出文件。** Foothold 不連線、不執行任何東西。

---

## 0. 先玩示範資料(兩分鐘)

```bash
foothold demo          # 建立虛構的 demo-lab 並設為目前
foothold board         # 一頁總覽
foothold observe       # 掃描輸出裡找到的設定問題與情報
foothold next          # 下一步
```

demo 裡的 IP、帳號、密碼全是假的,用來熟悉介面。玩完可以 `foothold archive demo-lab` 收起來。

## 1. 開一場 engagement

```bash
foothold new "HTB-Blog" --scope 10.10.10.0/24 --platform HTB
```

- **scope 是硬閘門。** 只有 scope 內的主機會被匯入、被建議;空 scope 等於什麼都不授權。
- 可寫 IP、CIDR、主機名、`*.網域`;格式錯(例如 `/33`)會直接拒絕。
- HTB Academy 題目給的帳號:`foothold cred htb-student '題目給的密碼' --source given`,writeup 會放進標頭。
- HTB Academy 題目先登錄:把頁面的題目區複製存檔,`foothold question import q.txt`(或 `pbpaste | foothold question import -`),會變成 Q1、Q2…;也可以 `foothold question add q1 q2 q3`。答題用 `foothold flag Q1 <答案>`。`foothold question` 看進度,`board` 會列待答,writeup 的答案表依題目順序、沒答的標 TODO。

## 2. 把掃描結果餵進來

```bash
nmap -sC -sV -oA scans/initial 10.10.10.5     # 你自己跑
foothold import scans/initial.xml              # -oX / -oG / -oN 都行
```

或開一個 tmux pane 讓它自己吃:

```bash
foothold watch ./scans          # 新檔/改過的檔自動匯入;寫到一半的檔下次再試
                                # watch 跑著時照常用 note/finding/flag:兩邊同時改時,後存的一方會收到「被改過、請重新執行」而不是默默蓋掉;watch 會自己重載重掃
foothold board --live           # 另一個 pane:看板自動刷新
```

也可以 `foothold import -` 從 stdin 讀(例:`xclip -o | foothold import - --name snmpwalk_10.0.0.5`)。

支援自動辨識:nmap(XML / greppable / normal,含 `-sC` 輸出)、RustScan(主控台 `Open IP:PORT`、`-g`,或接 nmap 的整份輸出)、feroxbuster、gobuster dir(要加 `--url`)、ffuf `-of json`、NetExec / CrackMapExec(含 `--users`、`--loggedon-users`、`--sessions`)、kerbrute userenum / passwordspray / bruteuser、hashcat potfile / john.pot、/etc/shadow 或 `unshadow` 輸出、BloodHound users.json(或 zip)、enum4linux-ng `-oJ`、Responder(主控台或 logs)、Nuclei `-jsonl`、secretsdump、mimikatz(logonpasswords / lsadump::sam)、Kerberoast / AS-REP 雜湊檔、smbmap、smbclient -L、smbclient 的 ls / `recurse ON; ls`、rpcclient、ldapsearch LDIF、`net user`、`net accounts`、onesixtyone、snmpwalk、ssh-audit、showmount、dig axfr、gobuster dns、dnsenum、smtp-user-enum、lookupsid / NetExec `--rid-brute`、GetADUsers、ldapdomaindump、WhatWeb、WPScan、Metasploit ipmi_dumphashes / *_login、hydra、ODAT。

### 認得哪些輸出

| 工具輸出 | 怎麼存 | Foothold 拿到什麼 |
|---|---|---|
| nmap | `-oX` / `-oG` / `-oN`(含 `-sC`) | 主機、服務、版本、NSE 輸出 |
| RustScan | 主控台輸出、`-g`,或接 nmap 的整份輸出 | 開放埠(服務名稱靠 nmap 補);接 nmap 時兩邊合併,nmap 的服務資訊優先 |
| feroxbuster / gobuster dir / ffuf | 原始輸出;gobuster 加 `--url`;ffuf `-of json` | Web 路徑 → 路徑線索;ffuf 對 `Host: FUZZ…` 的 vhost 掃描、`gobuster vhost`(加 `--url`)→ 主機名(`foothold hosts` 產 /etc/hosts 行) |
| NetExec / CrackMapExec | 主控台輸出存檔(`tee`) | 憑證與可用位置、Pwn3d!、主機名/網域/SMB 簽章、`--shares`、`--users`、`--pass-pol` |
| kerbrute userenum | 主控台輸出 | 帳號名單 |
| kerbrute passwordspray / bruteuser | 主控台輸出 | `VALID LOGIN` 記為密碼,標記在輸出裡的 KDC 上可用(kerberos) |
| ldapsearch / windapsearch | LDIF 輸出存檔 | 帳號名單與 asrep/spn/停用/admincount/desc-pw 標記(由 userAccountControl、SPN、description 判斷) |
| onesixtyone | 主控台輸出存檔 | 回應的 SNMP community(記在 161/udp;非預設字串視為秘密遮蔽),`observe` 提議 finding |
| showmount | `showmount -e <IP>` 輸出存檔 | NFS 匯出清單(與 nmap nfs-showmount 同一處),對任意主機匯出會被 `observe` 提出 |
| dig | `dig axfr <zone> @<IP>` 輸出存檔 | A 紀錄替已知 scope 內主機補主機名、列出還沒掃過的 scope 內 IP;DNS 伺服器記為允許 zone transfer |
| smtp-user-enum | 主控台輸出存檔 | 存在的帳號(scope 內主機) |
| Windows `net user` | `net user /domain` 輸出存檔 | 帳號名單 |
| rpcclient | `enumdomusers` / `querydispinfo` 輸出存檔 | 帳號名單;描述欄疑似寫著密碼的帳號標 `desc-pw`(描述內容不存) |
| BloodHound | `users.json` / `computers.json` 或整個 zip | 帳號與 asrep/spn/停用標記;已知主機的 OS、FQDN、無限制委派 |
| enum4linux-ng | `-oJ` | 帳號、可列出的 share、密碼政策 |
| smbmap | 主控台輸出存檔(新舊版皆可) | share 與權限(guest/匿名/已認證),`-R` 的檔案清單略過 |
| Responder | 主控台或 `logs/*NTLMv2*.txt` | 每個帳號一筆 NetNTLM 雜湊 |
| secretsdump / hashdump | 主控台輸出存檔 | 帳號的 LM:NT 雜湊(略過機器帳號、空密碼;分辨 NTDS/DCSync、本機 SAM、一般來源) |
| mimikatz | `sekurlsa::logonpasswords`、`lsadump::sam` 輸出存檔 | 帳號的 NT 雜湊與明文密碼(略過機器帳號、`(null)`、空雜湊;輸出沒有主機,不標記可用) |
| GetUserSPNs / GetNPUsers / NetExec `--kerberoasting` `--asreproast` | 雜湊檔或主控台輸出 | 每個帳號一筆 Kerberoast / AS-REP 雜湊(待破解);只有帳號表時標 spn / asrep |
| Metasploit `scanner/*/…_login` | 主控台輸出存檔 | 成功登入的帳密,標記在哪台哪個服務可用(失敗的略過) |
| ldapdomaindump `domain_users.json` | 原檔 | 帳號與 asrep/spn/disabled/admincount/desc-pw 標記(描述內容不存) |
| snmpwalk | 主控台輸出存檔,匯入時加 `--url snmp://<IP>`,或檔名帶 IP(`snmpwalk_10.0.0.5.txt`,`watch` 也適用) | sysDescr/sysName/sysContact;值看起來含帳密(程式參數裡的 `-p`、password=…)時只記筆數不存內容,`observe` 提議 finding |
| smbclient ls | `smbclient //<IP>/<SHARE> -N -c 'recurse ON; ls'` 的輸出存檔,`--url smb://<IP>/<SHARE>`(埠不是 445 時 `smb://<IP>:<埠>/<SHARE>`) | 該 share 記為可讀(READ,取代 `smbclient -L` 的 LIST);依檔名標出值得先看的檔案(私鑰、密碼庫、web.config／unattend.xml 等設定、腳本、備份與磁碟映像、檔名提到密碼),只看檔名不讀內容;`show <IP> --scripts` 看清單。輸出裡沒有身分,所以不會判定匿名可讀 |
| ssh-audit | 主控台輸出存檔,`--url ssh://<IP>` 或檔名帶 IP;SSH 不在 22 埠時用 `--url ssh://<IP>:<埠>` | 軟體版本、[fail] 演算法、列出的 CVE;`observe` 提議「SSH 支援不安全的演算法」 |
| `smbclient -L` | 主控台輸出存檔,匯入時加 `--url smb://<IP>`,或檔名帶 IP(輸出裡沒有目標) | share 名稱(權限未知,記為 LIST,不觸發 share finding) |
| `net accounts`(`/domain`) | 主控台輸出存檔 | 密碼政策:最短長度、鎖定門檻、鎖定時間與觀察窗;任何匯入檔裡有 enum4linux 式政策段落也會一併記下 |
| impacket-GetADUsers `-all` | 主控台輸出存檔 | 使用者帳號名稱 |
| impacket-lookupsid / NetExec `--rid-brute` | 主控台輸出存檔 | 使用者帳號名稱(群組、別名、電腦帳號略過) |
| WhatWeb | 預設(brief)輸出存檔 | 技術與版本掛到 HTTP 服務(標題、IP、Cookie 等自由文字不存);`next` 的技術棧步驟列出、CMS 步驟指向對應筆記 |
| WPScan | 主控台輸出存檔或 `--format json` | WordPress 核心/主題/外掛版本(含已知弱點數)掛到 HTTP 服務、帳號名單、密碼攻擊找到的帳密;`observe` 提議上傳目錄可列表、元件有已知弱點 |
| dnsenum | 主控台輸出存檔 | A 紀錄的名稱掛到已知的 scope 內主機(不建主機、不標 zone transfer) |
| gobuster dns | 主控台輸出存檔(建議 `--show-ips`) | 子網域對到已知的 scope 內主機;沒附 IP 的只列出,不建主機 |
| ODAT(`all`/`sidguesser`/`passwordguesser`) | 主控台輸出存檔 | 有效的 Oracle SID、找到的帳密(標記 oracle 可用);`next` 的 SID 步驟顯示已知 SID |
| hydra | 主控台輸出存檔(或 `-o`) | 找到的帳密,標記在哪台哪個服務可用 |
| Metasploit ipmi_dumphashes | 主控台輸出存檔 | IPMI RAKP 雜湊(待破解)、預設密碼命中;`observe` 提議 finding |
| /etc/shadow | 讀到的 shadow(或備份)、`unshadow passwd shadow` 輸出;`--url ssh://<IP>` 或檔名帶 IP 會記下來源主機 | 每個帳號的 crypt 雜湊(md5crypt、sha256crypt、sha512crypt、bcrypt、yescrypt、傳統 DES);鎖定帳號只計數,空密碼帳號直接列出。`creds --uncracked --export` 依演算法分檔,並標 hashcat 模式或 `john --format=crypt` |
| hashcat / john | hashcat potfile 或 `--show` 輸出、john.pot、`john --show`(對 unshadow 或 shadow 檔) | 破解出的密碼對回帳號(NT、Kerberoast、AS-REP、NetNTLMv2、IPMI、shadow crypt) |
| Nuclei | `-jsonl` | 結果掛到服務,`observe` 提議 finding |
| 本機列舉 / LinPEAS / WinPEAS / pspy | 存成文字檔後用 `local <IP> <檔>` | 提權線索 |
| shell 歷史 | `cmds import ~/.zsh_history` | 碰到 scope 目標的指令(writeup 用) |

全部只讀檔;壞掉的單筆資料會略過,不會讓整份匯入失敗。

## 3. 看觀察與下一步

```bash
foothold observe                 # 例:SMB 簽章未強制、FTP 匿名、TLS 憑證裡的主機名、AD 網域
foothold observe --accept 1      # 同意才寫入;--dismiss 2 不再提示
foothold next
```

`next` 會:

- 先列**缺口**(沒設網域、內網段還沒主機、有未處理的觀察…)
- 列 **Web 路徑線索**(`.git`、`wp-`、API、上傳、檔案參數、備份檔…)
- 列**憑證重用**目標(已驗證的帳密還沒試過的同類服務)
- 依主機 → 階段(免認證 / 帶憑證)列檢查項,每條都指向你 Pentest-Note 的筆記,並附 `done` 參數
- 每條下方註明哪些工具的輸出 Foothold 讀得懂(例:CMS 步驟 → WPScan、WhatWeb),跑完存檔 `import` 回來;`next -q` 不顯示

要讓 Claude 接手(訂閱裡的 Claude Code skill)時,`foothold brief` 印出一頁 Markdown 現況:主機、遮蔽後的憑證、帳號標記與密碼政策、未答題目、待確認觀察、提權線索與前幾名下一步。skill 每次對話先讀它。需要結構化資料(主機、遮蔽後憑證、重用、觀察、下一步)時用 `foothold brief --json`。

做完一項:

```bash
foothold done 10.10.10.5 445/tcp smb-shares
```

## 4. 記錄你拿到的東西

```bash
foothold set domain inlanefreight.local
foothold cred svc_sql 'Pass123'
foothold cred-valid 1 10.10.10.5 smb             # 驗證可用 → 主機標記為已有立足點
foothold cred-valid 1 10.10.10.6 smb --failed    # 試過無效 → 不再建議
foothold finding "SMB 匿名可讀 share" --severity medium --host 10.10.10.5
foothold flag user 'HTB{...}'
foothold note "WinRM 進得去但沒權限讀 C:\\Users\\Administrator"
```

破解結果也直接 `import`:hashcat 的 potfile 或 `--show` 輸出、john.pot(NT、Kerberoast、AS-REP、NetNTLMv2、shadow crypt)會變成該帳號的密碼憑證(來源標 `cracked`),NT 雜湊與 shadow 的 crypt 雜湊會對回已存的雜湊憑證(crypt 要完全相同,大小寫有差)。

NetExec 的輸出直接 `import`:成功登入會自動變成憑證並標記可用位置,`Pwn3d!` 記為管理員里程碑;`--shares` 的表格也會讀:每個 share 記在登入的帳號(或匿名)名下,`show <IP>` 看得到。

## 4.5 拿到 shell 之後:本機提權線索

把你在目標上跑的列舉輸出存成檔(或用管線),丟給 `local`:

```bash
foothold local 10.10.10.5 enum.txt          # 或:cat enum.txt | foothold local 10.10.10.5 -
```

認得:`id` 的群組(docker、lxd、disk、adm、sudo)、`/etc/crontab` 與 pspy 輸出(tar 萬用字元、root 跑的非系統腳本)、`ls -l` 看到的可寫 /etc/passwd、可讀 /etc/shadow、可寫 systemd 單元、`ps` 裡 root 的 tmux socket、`echo $PATH` 含 `.`、`sudo -l` 可執行項目與 `env_keep LD_PRELOAD`、`getcap` 的危險 capability、SUID 清單裡的非預設檔、`/etc/exports` 的 `no_root_squash`、grep 式的密碼命中(`/var/www/html/wp-config.php:…DB_PASSWORD…`,只記路徑不記值)、`whoami /priv` 的特權(SeImpersonate、SeBackup…)、`whoami /groups` 的內建群組(Server Operators、DnsAdmins…)、`cmdkey /list` 的已存憑證、HKLM 與 HKCU 都開的 AlwaysInstallElevated、`wmic service get name,pathname`/`sc qc`/WinPEAS 標出的未加引號服務路徑。`uname -a`、`sudo -V`、`snap version` 的版本(提示對照已知漏洞)。存檔的 LinPEAS / WinPEAS 報告也可以直接丟進來(色碼會去掉,認得同樣的事實,LinPEAS 的 `ls -l` 式 SUID 清單只算 root 擁有的非預設檔)。每條都指向你 `05-Privilege-Escalation/` 的筆記;`next` 會列出,做完 `foothold done <IP> local '<key>'`。

## 5. 多網段

```bash
foothold scope add 172.16.5.0/24
foothold pivot add 10.10.10.5 172.16.5.0/24 --via chisel
foothold pivot                       # 依網段列主機與到達方式
```

樞紐只能指向 scope 內的網段。

## 6. 出文件

```bash
foothold writeup --out "Blog.md"           # HTB-Academy writeup 骨架,TODO 處補敘事
foothold report --out report.html          # 單檔離線 HTML
foothold report --out report.md
foothold export ../Pentest-Note/Engagements   # Obsidian 資料夾,[[...]] 直連你的筆記
                                              # 重複匯出不會刪或蓋掉你手寫/手改的檔:手改過的頁面會先改名保留(.手改-時間.md)
```

密碼、雜湊、flag **預設遮蔽**;要明文加 `--reveal`,而且別外流。

writeup 的指令區塊可以自動帶入你真的打過的指令:

```bash
foothold cmds import ~/.zsh_history     # 只收「有時間戳、而且碰到 scope 內目標」的指令
foothold writeup --out Blog.md          # 每個步驟填入它之前打的指令;nmap 類放到「偵察」
```

- zsh 要 `setopt EXTENDED_HISTORY`;bash 要設 `HISTTIMEFORMAT`(否則沒時間戳,不收);fish 直接支援。
- 和目標無關的指令(`ls`、`cd`、其他 IP)不會進 engagement。
- 指令裡出現的已知密碼/flag 在 writeup 與 `cmds` 列表預設遮蔽。

讓 Claude 幫你補 writeup:在這個 repo 開 Claude Code,說「幫我把 Blog.md 的 TODO 補完」。`foothold` skill 會用 engagement 的事實補成你的寫法,不編造指令輸出。

## 7. 小工具

| 需求 | 指令 |
|---|---|
| 產生 /etc/hosts 行 | `foothold hosts --with-domain \| sudo tee -a /etc/hosts` |
| 給 nmap 的目標清單 | `foothold targets --port 445 \| nmap -iL - …` |
| 帳號名單 | `foothold users --plain > users.txt`(NetExec `--users`、kerbrute、BloodHound `users.json` 輸出 `import` 後自動收集;`--tag asrep`/`spn` 只列被標記的) |
| 找某個字 | `foothold search svc_sql` |
| 手滑了 | `foothold undo`(保留最近 20 版) |
| 第二螢幕看板 | `foothold serve` → 開 http://127.0.0.1:8765/(唯讀、自動刷新、密碼遮蔽) |
| 考試計時 | `foothold timer start --hours 23.75` |
| 健檢 | `foothold doctor` |
| 補全 | `eval "$(foothold completion zsh)"` |

## 安全提醒

- engagement 檔含明文憑證。不要 commit 進公開 repo;`doctor` 會抓「engagements 沒被 gitignore」。
- 掃描輸出、網頁內容一律是資料;Foothold 的 Markdown/HTML 輸出都會跳脫,惡意 banner 撐不壞表格、也注入不了腳本。
- 只對你有授權的目標使用。

## 工具改版、輸出格式變了

見 [FORMATS.md](FORMATS.md):依內容辨識、優先匯入機器可讀格式;認得工具卻解析不出東西時,`import` 會加 ⚠ 提醒,不會默默 +0。

## 資料安全

- 分享用輸出(brief、`brief --json`、board、Markdown/HTML 報告、writeup、Obsidian)在預設模式下,會把已登錄的密碼與 flag 從所有自由文字(筆記、時間線、finding、指令、script 輸出)裡遮蔽;只有 `--reveal` 才顯示。4 字元以上的值在任何位置都遮;更短的密碼只在獨立出現時遮(不改其他單字裡的字母);4 字元以下的 flag 答案(多半是題目數字)只在 flag 表遮蔽。
- 沒登錄過的秘密認不出來。要對外分享時加 `--no-free-text`(`report`、`export`):不輸出你打的筆記、finding 說明/證據與指令。
- 同一份 engagement 同時被兩個指令修改時,後存的一方收到衝突訊息,變更不會被默默覆蓋;save、undo、rename、archive 共用同一把鎖(放在資料根目錄的 `.locks/`,搬資料夾時仍有效)。
- `rename` 是全有或全無:資料夾、JSON 裡的名稱、目前案件指標一起改,失敗就全部復原。
- 存檔是完整寫入後才取代正式檔;較新版 Foothold 寫的資料檔(或含這版不認得的欄位,包括主機、服務等巢狀資料)只讀不寫。
- 平台:Linux / macOS 在 CI 測試。Windows 沒有列入正式支援,也沒有 CI;程式在 Windows 用 `msvcrt` 檔案鎖、每次寫入用不同暫存檔名,但沒有實機驗證。
