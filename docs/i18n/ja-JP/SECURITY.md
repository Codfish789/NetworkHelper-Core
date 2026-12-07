# セキュリティポリシー

[English](../../../SECURITY.md) | [简体中文](../zh-CN/SECURITY.md) | [繁體中文](../zh-TW/SECURITY.md) | **日本語**

## アーキテクチャ上のセキュリティ境界

`NetworkHelper-Core` は厳格な多層防御（defense-in-depth）の不変条件のもとで動作します。

1. **ループバック限定のデータプレーンおよびコントロールプレーン**：
   - Control HTTP/SSE リスナーはデフォルトでループバックインターフェース（`127.0.0.1`、`::1`、`localhost`）のみにバインドし、ループバック `Host` ヘッダの強制、`Origin` および `Sec-Fetch-Site` Fetch Metadata の検証、定数時間 Bearer トークン認証（または使い捨て 30 秒 SSE チケット）を要求し、未認証の外部バインドを拒否します。`control.allowExternal=true` を明示的に有効化した場合、CORS には明示的な `control.allowedOrigins` が必須となります。
   - Unix ドメインソケットはプライベートディレクトリ権限（`0700`）、ソケット権限（`0600`）、unlink 前の稼働ソケット確認、および `SO_PEERCRED` / `LOCAL_PEERCRED` によるピア UID 検証を強制します。
   - Windows 名前付きパイプは明示的 SDDL DACL（`SYSTEM`、`Administrators`、`OWNER RIGHTS (OW)` のみ）、`FILE_FLAG_FIRST_PIPE_INSTANCE`、`PIPE_REJECT_REMOTE_CLIENTS`、および匿名クライアント SQOS フラグを強制します。
2. **フェイルクローズ MITM リバースプロキシとアウトバウンド SSRF 防御**：
   - オプションのローカルリバースプロキシは厳格にループバックアドレスのみにバインドし、具体的な RFC 1035 SNI ホスト名を検証し（`allowAll=true` 下でも IP リテラルおよびワイルドカードを拒否）、厳格な HTTP/1.x ヘッダ／読み込み予算を適用し、WebSocket アップグレード時にはアップストリームの `101 Switching Protocols` を検証したうえで、許可リスト外のトラフィックは TLS 終端を行わず生 TCP としてトンネリングします。
   - すべてのリモート取得（クラウドサブスクリプション、ルールパックインポート、CDN エッジ IP フィード、カスタム IP フィード、速度プローブ）では HTTPS 限定 URL を強制し、`https:// -> http://` へのリダイレクトダウングレードを遮断し、名前解決されたすべてのダイヤル先 IP を `netguard.IsRoutablePublicIP` で検証します。
3. **秘密鍵およびファイルシステムの完全性**：
   - 読み取り専用のステータス取得呼び出しで Root CA 秘密鍵が生成されることは決してなく、`POST /api/v1/ca/rotate` によって鍵をローテーションできます。
   - トランザクション型ファイル書き込み（`config.yaml`、`rules.yaml`、`subscriptions.yaml`、`state.json`、`audit.jsonl`、`control.secret`）はシンボリックリンク／リパースポイントを拒否し、OS ファイルロック（`flock` / `LockFileEx`）でプロセス間アクセスを直列化し、プライベートファイル ACL／モードを強制します。
4. **信頼できないデシリアライズおよび DoS の防止**：
   - ルールパックには、ペイロードサイズ（4 MiB）、ルール数（4096）、YAML ネスト深度（32）、ノード展開数（100,000）の厳格な上限が適用されます。

## 脆弱性の報告

セキュリティ上の問題は、本リポジトリの GitHub Security Advisories を通じて非公開でご報告ください。再現手順、OS／アーキテクチャ、影響を受けるバージョンを併記してください。修正が完了するまで脆弱性の詳細を公に開示しないでください。
