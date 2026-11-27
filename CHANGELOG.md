# Changelog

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
