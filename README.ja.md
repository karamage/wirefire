<div align="center">
<img src="docs/images/icon.png" width="128" alt="">

# Wirefire

**Macネイティブのパケットアナライザ。** すべてSwiftで書かれ、外部ライブラリには依存していません。

[English](README.md)
</div>

![キャプチャの問題点を一覧する概要画面](docs/images/overview-ja.png)

WirefireはWiresharkのようにネットワークの通信を記録・解析するアプリで、フィルタの書き方もWiresharkと同じです。違いは次の3点です。

- **最初に診断結果を表示します。** 接続拒否、再送、DNSのタイムアウト、証明書の期限切れ、平文のパスワードなどを検出し、その意味と根拠となるパケットを示します。
- **パケットごとに、どのアプリの通信かが分かります。** このMacでのキャプチャにはプロセス名が付くため、`process.name == "Safari"`で絞り込めます。
- **rootでは動きません。** 管理者権限を使うのはApple製の`tcpdump`だけです。信頼できないデータを解析するコードには権限を与えていません。

## インストール

macOS 14以降が対象です。ビルドにはSwift 6に対応したXcodeが必要です。動作を確認しているのはmacOS 26とXcode 26の組み合わせです。

```sh
git clone https://github.com/karamage/wirefire.git && cd wirefire
Scripts/build-app.sh            # dist/Wirefire.app ができます
open dist/Wirefire.app
```

> **現状:** 最初のバージョンです。ファイルの解析は十分にテストしていますが、管理者パスワードを使うライブキャプチャとSSH経由のキャプチャは、代用の環境による自動テストしか行っていません。動作の[報告](https://github.com/karamage/wirefire/issues)を歓迎します。

手元にキャプチャがなければ、最初の画面の「サンプルを見てみる」から試せます。

## 主な機能

![HTTPリクエストとウォーターフォール](docs/images/http-ja.png)

- **パケット:** 一覧、フィールドのツリー、バイト列を連動して表示します。再構成や復号をした後のデータでも、フィールドに対応するバイトが分かります。
- **HTTP:** HTTP/1.1とHTTP/2のリクエストをウォーターフォールで表示します。本文はgzip、deflate、Brotliを展開して表示し、cURLコマンドとしてコピーもできます。
- **通信:** ストリームをテキスト、16進、シーケンス図、TCPシーケンス番号のグラフで確認できます。
- **統計:** スループット、再送、プロトコル、エンドポイント、プロセス、DNSの応答時間、TLSセッション（JA3/JA4）を集計します。
- **TLSの復号:** `SSLKEYLOGFILE`の鍵ログ、またはpcapngに埋め込まれた鍵を使い、TLS 1.2と1.3を復号します。
- **キャプチャ:** 1つまたは複数のインターフェイスに加え、SSH経由で別のマシンの通信も記録できます。
- **ファイル:** pcapとpcapng（gzip圧縮も可）を読み書きし、CSV、JSON、テキストに書き出せます。
- **大きなファイル:** 100万パケット、769MBのキャプチャを、8コアのAppleシリコンMacでは約5秒で開けます。

## TLSの復号

Firefox、Chrome、curl、Node.jsなどは、`SSLKEYLOGFILE`を設定するとセッション鍵をファイルに書き出します。

```sh
export SSLKEYLOGFILE=~/tls-keys.log
open -a Firefox
```

このファイルを「設定 → TLSの復号」で選んでください。ファイルを持つ人は誰でも記録した通信を復号できるので、使い終わったら削除してください。

## Wiresharkを使うべき場合

Wirefireはまだ新しいソフトウェアです。次の用途にはWiresharkが向いています。

- Wirefireが対応していないプロトコルの解析
- QUICとHTTP/3の復号（Wirefireが復号できるのは、接続先のサーバ名を含む最初のパケットだけです）
- DTLS、Kerberos、IPsec、WPAの復号
- Luaプラグイン、列のカスタマイズ、色分けルール

フィルタ、pcapng、鍵ログは両方で使えるため、いつでも乗り換えられます。

## プライバシー

SSH経由のキャプチャを除き、Wirefireが自分から通信することはありません。利用状況の送信も、ホスト名の問い合わせも行いません。権限の分離については[ARCHITECTURE.md](ARCHITECTURE.md)（英語）で説明しています。

閲覧を許可された通信だけをキャプチャしてください。

コマンドラインの使い方と対応プロトコルは[英語版](README.md)をご覧ください。

[MITライセンス](LICENSE)
