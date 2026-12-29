# Changelog

## Unreleased

- scope 閘門補兩個回歸測試(tests/test_store.py):筆記裡的主機名只在該主機 IP 在範圍內時才算在範圍內;精確主機名不會比對到包含它的名稱(`notexample.com`、`example.com.evil.net`)。改壞這兩處時,原本 492 個測試都會通過,現在會失敗。
- 同時有 IPv4 與 IPv6 主機時,`topology.segments()`(board、報告的網段)與 `foothold targets` 不再丟出 `TypeError`;新增 `store.ip_sort_key`,先排 IPv4 再排 IPv6,各自照位址數值排序。
- 新指令 `vault`:把 engagement 寫進 cpts-prep-vault 的 Exam。每台主機一篇 `Exam/Targets/<ip>.md`、每個 finding 一篇 `Exam/Findings/F<id> <標題>.md`,frontmatter 欄位和 vault 範本相同,所以 Targets.base、Findings.base 的表格直接有資料;status/access 只從 Foothold 記錄推出(有可用憑證=user、有管理員 milestone=admin)。`Exam/Foothold/` 放 Credentials(含 Reuse Matrix)、Flags、Network Map.canvas(依網段分組、pivot 畫成箭頭)。用 `.foothold-vault.json` 記住自己寫過的檔:你改過或自己建的檔不覆寫、不搬走,不再需要且沒被改過的才刪。預設遮蔽密碼與 flag。
- 同一次 `nmap -oA` 的 .xml 與 .nmap/.gnmap 都匯入時,服務不再顯示成「vsftpd 3.0.3 3.0.3」:文字格式的 VERSION 欄只是 -oX 已拆好的 product/version 的另一種寫法,不再蓋掉;文字格式回報不同版本時更新 product 並清掉舊的 version/extra。重新匯入相同輸出時「更新」計數為 0(以前腳本輸出相同也算一筆)。
- ssh-audit 匯入:`--url ssh://IP:2222` 的埠會用上。ssh-audit 3.1 的一般輸出沒有 target 行,以前一律掛到 22/tcp,SSH 在別的埠時會多出一個空的 22/tcp、真正的服務反而沒有結果。`smbclient -L` 匯入同樣改用 `--url smb://IP:埠` 的埠(以前一律 445/tcp)。
- `dig axfr` 匯入後,observe 的「DNS 允許 zone transfer」證據寫成 `dig AXFR <zone>: N records`,不再說是「nmap dns-zone-transfer 有回應」(接受後會原樣進報告)。`dig -p` 非 53 埠的結果掛到該埠。
- 新匯入格式 `/etc/shadow` 與 `unshadow` 輸出:crypt 雜湊存成 `crypt` 憑證,`creds --uncracked --export` 依演算法分檔並標 hashcat 模式(500/7400/1800/3200/1500)或 `john --format=crypt`(yescrypt)。也認得傳統 DES(13 字元)。`john --show`(unshadow 或 shadow 輸入)也能匯入;同名帳號有多筆 shadow 雜湊時不猜,請改匯入 john.pot。john.pot 與 hashcat potfile 的 crypt 行會對回帳號。對應 Pentest-Note 的 Shadow-File-Cracking。
- 新匯入格式:`smbclient //IP/SHARE -c 'recurse ON; ls'`(或單層 `ls`)。需要 `--url smb://IP/SHARE`;share 記為 READ,並依檔名列出值得先看的檔案(私鑰、.kdbx、web.config、unattend.xml、Groups.xml、腳本、備份與磁碟映像、檔名提到密碼)。
- 第三次審查修正(5 項,測試在 tests/test_share_redaction.py、tests/test_lifecycle_locking.py):
  - 短密碼:1–3 字元的已登錄密碼在自由文字中以獨立 token 遮蔽(不改其他單字);`mask()` 對 4 字元以下一律全遮。新增 `report --no-free-text`、`export --no-free-text`,對外分享時不輸出筆記、finding 說明/證據與指令。
  - `rename` 全有或全無:移動前先確認可寫,儲存失敗就把資料夾搬回;資料夾、JSON 名稱、目前案件指標一致。
  - save、undo、rename、archive 共用同一把跨程序鎖,鎖放在資料根目錄 `.locks/<名稱>.lock`(搬資料夾仍有效,同程序可重入);存檔在鎖內先比對再建資料夾,所以封存後的遲到寫入會收到「被封存、改名或刪除」衝突,不會把資料夾變回來。兩個真實程序同時寫同一案件的測試確認沒有遺失。
  - 巢狀未知欄位(主機、服務、憑證、finding、事件)不再讓 load 崩潰:只解析認得的欄位,並把檔案標為只讀。
  - Windows:用 `msvcrt` 檔案鎖、暫存檔名改為每次唯一;文件註明 Windows 未列入正式支援、無 CI。
- 第二次外部審查修正(8 項,回歸測試在 tests/test_share_redaction.py、tests/test_persistence_safety.py):
  - 預設(未 `--reveal`)的 brief、`brief --json`、board、Markdown/HTML 報告、writeup、Obsidian 匯出,會先把已登錄的密碼與 flag 從所有自由文字遮蔽(筆記、時間線、finding 標題/說明/證據、指令、script 輸出、提權線索),在截斷與跳脫之前處理;測試搜尋整份輸出確認沒有明文。
  - 同時編輯不再遺失資料:load 記住當時的檔案內容,save 在跨程序鎖內檢查;檔案已被別人改過就拒存並明確說明(`ConflictError`),`watch` 遇到衝突會重載後重掃。
  - Obsidian 重複匯出只刪除/覆寫本工具上次寫出且未被改過的檔(`.foothold-export.json` 記錄雜湊);手寫的新檔保留,手改過的頁面改名保留為 `.手改-時間.md`。
  - 寫檔確實寫完(處理 short write、fsync)才取代正式檔,失敗時正式檔保持原樣。
  - 存檔不再把已存在的資料根目錄權限改成 0700(engagement 資料夾與機密檔仍是 owner-only)。
  - 較新 schema 的資料檔只讀不寫;同版本中不認得的頂層欄位會原樣保留寫回。
  - `watch` 會存下「看過、不是工具輸出」的檔案快取;大小與修改時間沒變就不重算雜湊。
  - BloodHound zip 逐一處理成員,解壓後累計上限 50 MB、最多 16 個成員(以實際讀到的位元組計);中途失敗整包回復,不留下部分變更。
- 獨立審查修正(13 項,皆有回歸測試 tests/test_review_fixes.py):
  - hashcat potfile 匯入會濾掉終端機控制碼(含 `$HEX[]` 解碼結果),`mask()` 與 Markdown 輸出也一律去掉控制字元;控制碼過濾補上 C1(U+0080–U+009F)。
  - Markdown 輸出(報告、Obsidian、brief、writeup)跳脫 `[ ]` 與反引號,工具輸出不能變成連結或會自動載入的外部圖片;nmap 主機名稱必須像 DNS 名稱。
  - nmap 位址必須是合法 IP,否則略過並提示(避免一個惡意檔案讓 board/targets/export 壞掉)。
  - 指令清單(`cmds`、`search`、Obsidian 時間線、writeup)統一遮蔽:已知憑證、flag 值,以及 sshpass/NetExec/evil-winrm/hydra 的 `-p`/`-H`、`--password`、`--hashes`、xfreerdp `/p:` 的值(nmap 的 `-p` 不動)。
  - `search` 不再明文顯示非預設的 SNMP community。
  - 「網域已淪陷」只認本網域的特權帳號,本機 SAM 的同名 Administrator 不算。
  - IPv6:憑證可用位置的主機解析改用最後一個冒號切開,已拿下主機、橫向分析、`show`、`rm host` 都正確;`--url` 支援 `[IPv6]:port`。
  - 同一帳號兩種寫法(INLANEFREIGHT\bob 與 inlanefreight.local\bob)不再算成密碼重用。
  - 存檔遇到無法編碼的字元(JSON 裡的孤立 surrogate)改用替代字元,且先編碼再做快照,不再匯入後崩潰、白白吃掉歷史快照。
  - ldapdomaindump 網域推測改為線性時間,大檔不再卡住數十秒。
  - 格式變動提醒不再對已說明原因的匯入(不在 scope、還沒掃、對不到已存雜湊)誤報。
  - `archive --restore` 只接受資料夾名稱本身就是合法名稱、且含 engagement.json 的封存檔。
- 匯入 RustScan:主控台 `Open IP:PORT`、`-g` greppable,以及接 nmap 的整份輸出(兩邊合併,nmap 的服務資訊優先;只有 RustScan 看到的埠也保留)。遵守 scope。
- 格式變動防護:認得工具卻解析不出任何新資料時,`import` 會加 ⚠ 提醒(可能是工具新版改了格式),不再默默 +0;重複匯入同一份內容、或匯入器已說明原因時不提醒。新增 docs/FORMATS.md 說明防線與處理步驟。
- `demo` 把 svc_sql 設為 admincount(過度授權的服務帳號),展示特權帳號高亮(brief/報告)。
- `status` 也顯示狀態行(已拿下幾台、網域是否淪陷、flag 數)。
- `creds --export` 的 Kerberos 雜湊檔會標出其中幾筆是 RC4(破解較快,建議先跑)。
- `brief --json` 的 users 區塊加 `privileged` 清單(啟用中的 admincount 帳號),方便程式/skill 直接鎖定高價值目標。
- `brief` 狀態段列出特權帳號(admincount,排除停用)名稱,讓 Claude skill 直接看到高價值目標。
## 0.8.0 — 2026-11-28

- `brief`(文字版)新增「提醒」段,帶入 gaps 的高層提示(密碼重用、待破解 RC4、網域已拿下、未處理觀察等),讓 Claude skill 一眼看到。
- `demo` 的資料加入密碼重用情境(svc_sql/svc_backup 共用密碼、svc_sql 跨兩台有效),讓新手一跑就看到重用分析與橫向提示。
- writeup 標頭加「結果」一行(已拿下幾台、網域是否淪陷、flag 數)。
- `brief`(文字與 --json)頂部加上狀態行與 `domain_owned` 旗標,讓 Claude skill 一眼看出是否已拿下網域。
- 待破解雜湊的提示會標出其中幾個是 RC4(建議優先破),AES 較慢。
- `board` 與報告頂部加一行總結:主機數、已拿下數、網域是否淪陷、flag 數;網域淪陷時在 board 以綠色標示。
- `next` 的 Kerberoast/AS-REP 會把特權帳號(admincount)排到前面並標 ★,優先打下高價值目標。
- enum4linux-ng JSON 的特權群組成員(Domain Admins、Enterprise Admins、Administrators 等)會被標記為 admincount,`users --tag admincount`、board、報告都看得到。
- `brief --json`:輸出結構化現況(主機、遮蔽後憑證、重用、觀察、下一步),給 Claude skill 或其他程式解析;秘密一樣遮蔽。
- writeup 偵測到密碼重用時,學習重點會點出橫向破口,防禦段自動補上「各主機不同本機管理員密碼(LAPS)」。
- `next` 的 Kerberoast/AS-REP 步驟顯示已取得雜湊的加密類型分佈(RC4 易破 / AES 較慢)。
- `creds` 對 Kerberos roast 雜湊標出加密類型與破解難度(RC4 易破、AES 較慢),幫你決定先打哪個。
- 拿下網域雜湊庫(NTDS/DCSync 里程碑)後,`next`/`board` 的提示轉為收 flag、寫報告、必要時 pass-the-hash,不再只催列舉。
- Obsidian 匯出的 creds 頁也加上「密碼重用與橫向」區塊,與報告一致(秘密遮蔽)。
- Markdown 與 HTML 報告新增「密碼重用與橫向」區塊(秘密仍遮蔽),列出共用密碼的帳號與跨主機有效的憑證。
- `next` 的密碼噴灑步驟會依鎖定政策算出安全頻率(門檻減一、每觀察視窗),避免鎖帳號;無鎖定時明說。只提示,不執行。
- 匯入 NTDS/DCSync 網域雜湊庫時記為里程碑(網域淪陷),writeup 攻擊鏈與 board 最近事件會顯示。
- hash dump 匯入會分辨來源:NTDS/DCSync 網域庫(`secretsdump-ntds`)、本機 SAM(`secretsdump-sam`)、一般(`secretsdump`),記在憑證的 source 欄並顯示於匯入摘要。
- `next` 的里程碑提示:偵測到密碼重用→提示橫向(Local-Admin-Password-Reuse 筆記);有可用網域帳密但帳號還沒被圖收集標記→提示跑 BloodHound 收集。
- 密碼重用分析(`analysis.py`):多個帳號共用同一密碼/雜湊、或一組憑證在多台主機有效時,`brief` 與 `board` 會點出(祕密仍遮蔽),提示橫向移動。
- NetExec `--loggedon-users` / `--sessions` 輸出的帳號併入名單(只取名稱,略過機器帳號)。
- 匯入 mimikatz `sekurlsa::logonpasswords` / `lsadump::sam`:NT 雜湊與明文密碼(略過機器帳號、`(null)`、空雜湊;不標記可用主機)。
- 新文件 `docs/WORKFLOWS.md`:Footprinting、Web、AD 三種流程(只列 Foothold 指令;測試會檢查每行都能解析)。
- `creds --uncracked --export DIR`:待破解雜湊依類型寫成 `DIR/<類型>.txt`(0600、不覆蓋),給你自己離線破解;破解後 potfile 匯入回來。
- kerbrute passwordspray / bruteuser 的 `VALID LOGIN` 記為憑證,標記在 KDC 上可用;也會提示網域。
- 只打 `foothold` 不再報錯:沒有 engagement 時印快速上手,有的話印目前 engagement 與常用指令。
- 匯入的輸出裡有 `HTB{…}` 之類像 flag 的字串時提示數量(不顯示值),已記錄的 flag 不重複提示。
- `local` 把 grep 式的密碼命中(`/path:…password=…`)記成「檔案疑似含密碼」線索,只記路徑,指向 Credential-Hunting。
- `local` 認得 Windows 的 cmdkey 已存憑證、AlwaysInstallElevated(兩個 hive 都開才算)、未加引號且含空白的服務路徑(只看服務清單),指向 Windows-PrivEsc 速查。
- `brief`:給 Claude(skill)讀的一頁現況,秘密一律遮蔽、工具字串跳脫;skill 對話開始先跑它。
- `watch`:匯入失敗的檔案(例:沒給目標的 smbclient 輸出)不會每輪重複報錯,檔案內容變了才重試;目標主機還沒掃描的檔案,等 engagement 有新主機時自動重試。
- `watch` 與多檔 `import` 先處理 nmap 輸出,其他匯入才找得到主機(之前依檔名排序,`odat.txt` 會比 `scan.gnmap` 先跑而漏掉)。
- writeup「學習重點」列出做過的檢查項對應的 Pentest-Note 筆記(依完成順序)。
- `import` 完成後若有待確認的觀察,提示 `foothold observe`。
- `import -` 從 stdin 讀(可接管線或 heredoc);`--name shares_10.0.0.5` 給名稱,名稱帶 IP 時當作目標。
- 匯入 ldapdomaindump 或 dnsenum 時,若還沒設網域會提示 `set domain`。
- 密碼政策也從 `net accounts` 與舊版 enum4linux 輸出讀取(`board`/`next` 的噴灑提醒會用到)。
- `import` 認得 dnsenum:A 紀錄名稱掛到已知的 scope 內主機。
- 偵測 WhatWeb、snmpwalk 只看前幾百行,大檔匯入更快。

## 0.7.0 — 2026-11-28

- `import` 認得 ssh-audit(`--url ssh://<IP>` 或檔名帶 IP):版本、不安全演算法、CVE;`observe` 提議 low finding。
- `import` 認得 ODAT:Oracle SID 與有效帳密。
- smbclient -L 與 snmpwalk 檔名帶 IP 時(`shares_10.0.0.5.txt`)不必加 `--url`,`watch` 資料夾也能自動匯入。
- `import` 認得 snmpwalk(加 `--url snmp://<IP>`):系統資訊與主機名;值看起來含帳密時 `observe` 提議「SNMP 輸出洩漏疑似帳密」,內容不存。
- `import` 認得 `smbclient -L` 的 share 清單(加 `--url smb://<IP>`);只記名稱,權限未知不提議 finding。
- `local` 讀 pspy 輸出:root 反覆執行的非系統腳本與 tar 萬用字元成為 cron 線索。
- Markdown、HTML 報告、Obsidian 主機頁與 writeup 偵察段落列出網站指紋(WhatWeb 技術、WPScan 摘要)。
- `next` 每一步下方列出 Foothold 讀得懂的工具輸出(只列名稱,`-q` 隱藏),跑完直接 import 回來。
- `import` 認得 ldapdomaindump `domain_users.json`:帳號與五種標記,群組與電腦帳號略過。
- `import` 認得 impacket GetADUsers 表格:帳號進名單。
- `import` 認得 RID 列舉(impacket-lookupsid、NetExec `--rid-brute`):使用者帳號進名單,群組與電腦帳號略過。
- `import` 認得 WhatWeb:技術與版本掛到 HTTP 服務;`next` 的 CMS 步驟認出 WordPress/Drupal 時直接指向那份筆記。
- `import` 認得 WPScan(主控台或 JSON):版本與外掛摘要掛到 HTTP 服務,帳號進名單,有效登入記為憑證;`observe` 提議兩種 WordPress finding;`next` 的 CMS 步驟會提到已匯入。
- `next` 的 vhost 步驟列出這台已知的主機名稱(提示用 `foothold hosts` 產生 hosts 行)。
- `import` 認得 gobuster dns:附 IP 的子網域掛到已知的 scope 內主機,其餘只列出,不建主機、不擴 scope。
- `import` 認得 hydra 找到的帳密(`[22][ssh] host: … login: … password: …`):記為密碼並標記可用的服務。
- `import` 認得 Metasploit `*_login` 模組的成功登入(smb/ssh/ftp/mysql…):記為密碼並標記在哪台哪個服務可用。
- `import` 認得 Metasploit ipmi_dumphashes:RAKP 雜湊記為待破解憑證、預設密碼命中記為密碼;hashcat 7300 的 potfile 會對回;`observe` 提議「IPMI 2.0 RAKP 雜湊可被取得」。
- `import` 認得 smtp-user-enum 的 `<IP>: <user> exists`:帳號名單(只收 scope 內主機的結果)。
- `import` 認得 `showmount -e`(NFS 匯出)與 `dig axfr`(A 紀錄補主機名、列出 scope 內還沒掃的 IP、DNS 伺服器標記允許 zone transfer;不會因 DNS 結果自動新增主機)。
- `import` 認得 onesixtyone:回應的 SNMP community 記到 161/udp(sysDescr 不存;非預設字串在 `show`/`observe` 遮蔽),`observe` 提議「SNMP community 字串可被猜中」。
- ffuf vhost 掃描(`-H 'Host: FUZZ.網域'`,`-of json`)與 `gobuster vhost`(加 `--url`)匯入後變成主機名,接 `foothold hosts`。
- 安全:所有匯入的工具輸出(nmap banner/NSE、NetExec、smbmap、本機列舉、Web 路徑…)在儲存前去掉跳脫序列與控制字元,避免惡意 banner 或 share 名稱在 `board`/`next`/`show` 對終端機注入。
- 報告(md/html)列出帳號標記摘要(不需預驗證、有 SPN、adminCount、描述疑似含密碼);Obsidian 時間線頁的帳號帶 #標籤。匯入 LDIF、Kerberos 雜湊、kerbrute 時若尚未設定網域,會提示 `set domain`。
- `question import` 看到題目區的 `Target(s): <IP>` 不在 scope 時提示 `scope add`(不會自動加,授權由你確認)。
- `import` 認得 Windows `net user` / `net user /domain` 輸出:帳號名單。
- `observe` 從破解結果與 Responder 擷取推出 finding:Kerberoast / AS-REP / NetNTLMv2 破解出弱密碼、網路啟用 LLMNR/NBT-NS;`next` 的 Kerberoast/AS-REP 項目會標出已取得的雜湊數。
- `local` 多認得版本線索:`uname -a` / `/proc/version` 的核心版本、`sudo -V` 版本、`snap version` 的 snapd 版本(指向 Kernel-Exploits、Sudo、Snap 筆記;只提示對照,不附利用)。
- impacket GetUserSPNs / GetNPUsers 沒加 `-request` 的帳號表也認得:帳號標 spn / asrep。
- `question import <檔|->`:貼上 HTB Academy 題目區(認得 `+ 1 …` 行),自動編號 Q1、Q2…;`flag Q2 <答案>` 這種短標籤會對到完整題目。
- `observe` 多認得 nmap 腳本結果:Rsync 匿名列模組、MySQL/MSSQL 空密碼、SMTP 開放轉寄、IPMI cipher 0、DNS zone transfer(各附修補建議)。
- 服務對照補齊 Pentest-Note `03-Services/` 每一份筆記:Telnet、IMAP/POP3、R-Services、IPMI、Rsync,MSRPC 多一項 WMI;`observe` 對明文 Telnet、R-Services 提議 finding。
## 0.6.0 — 2026-11-28

- `import` 認得 ldapsearch / windapsearch 的 LDIF:帳號名單,依 userAccountControl、servicePrincipalName、adminCount、description 標 asrep/spn/disabled/admincount/desc-pw。Kerberoast/AS-REP 雜湊匯入時也會替帳號標 spn/asrep;BloodHound 與 enum4linux-ng 的描述欄同樣偵測 desc-pw。
- `import` 認得 rpcclient `enumdomusers` / `querydispinfo`:帳號名單。rpcclient 與 NetExec `--users` 的描述欄若像寫著密碼,帳號標 `desc-pw`,`observe` 提議「帳號描述欄疑似含密碼」(描述內容本身不存)。
- `import` 認得 smbmap 輸出(舊版與 1.10+):share 權限記到 SMB 服務,與 NetExec `--shares` 同一處,`observe` 一樣會提議可寫/匿名可讀。
- `import` 認得還沒破解的 Kerberoast / AS-REP 雜湊(GetUserSPNs、GetNPUsers 輸出檔,NetExec `--kerberoasting`/`--asreproast` 行):每帳號一筆,`next` 提醒破解,potfile 回填後自動不再列為待破解。
- `local` 讀得懂存檔的 LinPEAS / WinPEAS 報告:去色碼,`ls -l` 式 SUID 清單(只算 root 擁有的非預設檔),WinPEAS 的特權格式。
- `foothold creds`:列出憑證(預設遮蔽,`--reveal` 顯示),`--kind` 篩選,`--uncracked` 只列還沒有對應明文的雜湊。
- `import` 認得 secretsdump / hashdump 行(`user:rid:lm:nt:::`):記為雜湊憑證(略過機器帳號與空密碼),之後 potfile 會對回;potfile 不再把 LM:NT 配對誤當破解結果。NetExec `--sam`/`--ntds` 輸出的雜湊也一起收(同檔的登入結果照常處理)。

## 0.5.0 — 2026-11-28

- `local` 多認得:root cron 的 tar 萬用字元與非系統腳本、可寫 /etc/passwd、可讀 /etc/shadow、可寫 systemd 單元、root 的 tmux 共用 socket、PATH 含目前目錄;各自指向 05-Privilege-Escalation/Linux 對應筆記。
- 修正:記錄 finding(含 `observe --accept`)不再算里程碑,writeup 步驟與攻擊路徑不會被 finding 塞滿(舊資料也一併略過)。
- `observe`:內容探索找到 `/.git`(200/301/302)也提議「網站暴露 .git 目錄」;`status` 顯示帳號數。
- `import` 一次可給多個檔(`foothold import scans/*`),壞檔不影響其他檔;`--dry-run` 只預覽不存檔。`watch` 也能吃 BloodHound zip。
- `import` 認得 Nuclei JSONL / JSON 陣列:結果掛到對應服務,`observe` 依嚴重度提議 finding(info 不提議,標「需人工確認」)。
- 報告(Markdown/HTML)開頭加「摘要」:各嚴重度 finding 數、最嚴重三項、已取得存取的主機、攻擊路徑、題目進度。
- `observe` 新增網域層級 finding:帳號不需 Kerberos 預驗證、未設定帳號鎖定、密碼最短長度過短、非 DC 主機啟用無限制委派;writeup 附修補建議。
- `import` 認得 Responder 輸出(主控台或 `logs/*NTLMv2*.txt`):每個帳號留第一筆 NetNTLMv1/v2 雜湊,scope 外的用戶端略過;`next` 提醒還沒破解的雜湊,potfile 匯入後自動結案。
- `serve`:本機唯讀網頁看板(只綁回環位址、檢查 Host 防 DNS rebinding、只接受 GET、CSP、密碼一律遮蔽、自動刷新),適合放第二螢幕。
- BloodHound `computers.json`(或 zip 內):名稱對到已知主機時補 OS、FQDN,標記 unconstrained-delegation / laps;`board`、`show` 顯示。
- `import` 認得 enum4linux-ng JSON(`-oJ`):帳號、可列出的 share(依使用的帳號或匿名)、密碼政策;目標不在 scope 就略過。
- `board`:每台主機顯示未處理/全部提權線索數;帳號列顯示 asrep/spn 標記數。
- 密碼政策:NetExec `--pass-pol`(或 enum4linux 同格式行)匯入鎖定門檻、重置時間、最短長度、複雜度;`board` 顯示,`next` 的政策與噴灑項目直接附上。
- `stats` 多了「用過的提權線索」與「破解類型」統計(跨 engagement 看自己常走哪條路)。
- `import` 認得 BloodHound `users.json`:收帳號並標記不需預驗證(asrep)、有 SPN、停用、admincount;`next` 的 AS-REP/Kerberoast 項目列出被標記的帳號,`users --tag asrep --plain` 輸出名單。也能直接 `import` BloodHound 的 zip(只在記憶體讀 users.json,不解壓)。
- writeup「學習重點」預先列出做完的提權線索與破解取得的帳號。
- Kerberos 檢查項新增「密碼政策」與「依名單噴灑」;AS-REP 與噴灑需要使用者名單(`users` 或任一憑證)才出現,缺名單時 `next` 會提醒。
- `import` 認得 hashcat potfile / `--show` 輸出(NT、Kerberoast、AS-REP、NetNTLMv2):破解結果變成該帳號的密碼憑證,NT 雜湊對回已存的雜湊憑證,記里程碑。

## 0.4.0 — 2026-11-28

- `question`:登錄 HTB Academy 題目;`board` 顯示進度與待答,writeup 答案表依題目順序、未答標 TODO;Markdown/HTML 報告、Obsidian(勾選清單)、`stats` 都顯示題目進度。
- `local <host> <file>`:從已擷取的本機列舉輸出找提權線索(群組、sudo、capability、非預設 SUID、no_root_squash、Windows 特權與內建群組),指向 05-Privilege-Escalation 筆記;`next`/`show`/Obsidian 都會列出。
- `cmds import ~/.zsh_history`:只收碰到 scope 目標的指令;`writeup` 依步驟自動填入指令區塊(已知密碼遮蔽)。
- `users`:匯入 NetExec `--users` 與 kerbrute 的帳號名稱,`users --plain` 輸出清單。
- `next` 依未答題目的關鍵字把相關服務排前面。
- NetExec `--shares` 匯入:share 依帳號歸屬,`show` 列出,`observe` 提議可寫/匿名可讀 share,writeup 附修補建議。
- 不再追蹤 build/、egg-info。
- Markdown/HTML 報告列出 SMB share 與本機提權線索。
- 所有解析器加上變異測試;單筆壞資料略過而不是整份匯入失敗。
- 修正 CI lint(nmap.py 未使用變數)。

## 0.3.0 — 2026-11-28

新功能
- `import` 統一自動辨識(nmap -oX/-oG/-oN、feroxbuster、gobuster、ffuf、NetExec);`watch <dir>` 監看資料夾。
- `pivot` 網段與樞紐、憑證重用建議、`cred-valid --failed`。
- `writeup`:HTB-Academy 版型骨架;`stats`:跨 engagement 學習統計。
- `show <host>`、`note --host`、`search`、`board --live`、`hosts`、`targets`。
- `rm`、`edit-finding`、`undo`(自動快照 20 版)、`rename`、`archive`、`doctor`、`timer`、`demo`、`completion bash|zsh`。
- `observe` 規則表擴充(SNMP、Redis、MongoDB、NFS、HTTP 方法)。

修正
- `new` 同名會覆蓋既有 engagement(資料遺失)。
- 空 scope 時 nmap 仍匯入所有主機。
- `use` 不接受顯示名稱;scope 格式未驗證;`done` 不驗證參數。
- URL 非法 port 中斷 web 匯入;scope 外主機仍出建議;管線 BrokenPipe;損壞 JSON 直接 traceback。
- NetBIOS 與 DNS 網域被當成兩組憑證。

安全
- engagement、快照、封存、`--reveal` 輸出一律 0600 / 目錄 0700;`doctor` 抓權限過寬與未被 gitignore 的 engagements。
- Markdown/HTML 輸出跳脫目標回傳字串;封存還原拒絕路徑跳脫。

## 0.2.0 — 2026-11-28

- 可安裝:`pyproject.toml`,`pipx install .` 後直接用 `foothold`;`--version`。
- 資料位置:`$FOOTHOLD_HOME` → 已存在的 `./engagements` → `~/.local/share/foothold`(XDG)。
- `import-nxc`:NetExec/CrackMapExec 輸出 → 憑證、可用標記、主機名/網域/SMB 簽章。
- `observe`:從已存 NSE 輸出提議 finding(SMB 簽章未強制、FTP 匿名、.git)與情報(憑證主機名、AD 網域)。
- `export`:Obsidian 資料夾,wikilink 直連 Pentest-Note。
- `import-web`:feroxbuster / gobuster dir / ffuf JSON,路徑線索指向筆記。
- HTML 報告(單檔、CSP、全跳脫);Markdown 輸出跳脫惡意 banner。
- `next` 依主機→階段分組;`board`;`cred-valid` 憑證可用矩陣;`notes` 連結檢查。

## 0.1.0 — 2026-11-28

- 首版:engagement 狀態、scope 閘門、nmap XML/greppable 匯入、服務→Pentest-Note 對照、下一步引擎、Markdown 報告、CLI、Claude 訂閱 skill。
