# 三種常見流程

只列 Foothold 的指令。掃描與攻擊指令一律看你自己的 Pentest-Note,Foothold 不產生、不執行。
每個流程都有對應的端對端測試(`tests/test_footprinting_flow.py`、`test_web_flow.py`、`test_ad_flow.py`)。

## 1. Footprinting(HTB Academy 服務列舉)

```bash
foothold new footprinting --scope 10.129.0.0/16 --platform "HTB Academy Footprinting"
foothold question import q.txt              # 題目區整段複製存檔
mkdir scans && foothold watch scans         # 另一個視窗:存進 scans/ 的輸出自動匯入
```

存檔命名的小技巧:`smbclient -L`、snmpwalk、ssh-audit 的輸出裡沒有目標 IP,檔名帶上 IP 就好
(`shares_10.129.14.128.txt`、`snmpwalk_10.129.14.128.txt`、`ssh-audit_10.129.14.128.txt`)。
`watch` 會先處理 nmap 檔;還沒掃描的主機,等 nmap 結果進來會自動重試。

```bash
foothold observe        # SNMP 疑似帳密、SSH 弱演算法、FTP 匿名…(內容不存,確認後 --accept)
foothold next           # 每步下方列出「輸出可 import」的工具名稱
foothold flag Q1 <答案>
```

## 2. Web 目標

```bash
foothold import scan.xml whatweb.txt ferox.txt wpscan.txt hydra.txt   # 順序不拘,nmap 會先處理
foothold next --host 10.129.42.195      # CMS 步驟會直接指向 WordPress/Drupal 筆記
foothold hosts                          # 產生 /etc/hosts 行(只印不寫)
foothold creds                          # WPScan/hydra 的帳密:同一組帳號合併成一筆,標記可用的服務
```

## 3. Active Directory

```bash
foothold import scan.xml domain_users.json acc.txt asrep.txt   # ldapdomaindump、net accounts、AS-REP 雜湊
foothold set domain lab.htb                                    # 匯入時會提示網域
foothold users --tag asrep --plain > asrep-users.txt
foothold creds --uncracked --export hashes/                    # 依類型輸出雜湊檔,自己離線破解
foothold import hashcat.potfile nxc.log                        # 破解結果對回帳號;NetExec 標記可用
foothold observe && foothold board
```

## 任何時候

```bash
foothold brief          # 一頁現況(給 Claude skill 讀;秘密遮蔽)
foothold writeup --out writeup.md
foothold report --out report.html
```
