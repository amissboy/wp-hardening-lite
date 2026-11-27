# wp-hardening-lite

A single-file **must-use plugin** that closes the doors most automated WordPress attacks knock on,
without a heavy security plugin:

| | What it does |
|---|---|
| User enumeration | hides `/wp-json/wp/v2/users`, redirects `?author=N`, removes users from the core sitemap (for visitors) |
| XML-RPC | disables all `xmlrpc.php` methods (no `system.multicall` brute force), removes `X-Pingback` |
| Failed logins | locks an IP after 8 failures for 15 minutes (configurable), resets on success |
| Login errors | one generic message: no hint whether the username exists |
| Headers | `nosniff`, `SAMEORIGIN`, `Referrer-Policy`, `Permissions-Policy`, HSTS on HTTPS |
| Version | removes the WordPress generator tag |

No settings page, no database tables, no external requests. PHP 7.4+, WordPress 5.5+.

> افزونه‌ی سبک امن‌سازی وردپرس (mu-plugin). [راهنمای فارسی پایین صفحه](#راهنمای-فارسی)

## Install

```bash
cd /path/to/wordpress/wp-content
mkdir -p mu-plugins
curl -fsSL -o mu-plugins/wp-hardening-lite.php \
  https://raw.githubusercontent.com/amissboy/wp-hardening-lite/main/wp-hardening-lite.php
```

Must-use plugins load automatically (see *Plugins → Must-Use*) and cannot be disabled from the dashboard by an attacker
who only got an editor account.

## Configuration (optional, `wp-config.php`)

```php
define( 'WPHL_DISABLE_XMLRPC', false );            // keep XML-RPC (Jetpack, old mobile apps)
define( 'WPHL_MAX_FAILS', 5 );
define( 'WPHL_LOCK_MINUTES', 30 );
define( 'WPHL_CLIENT_IP_HEADER', 'HTTP_CF_CONNECTING_IP' ); // behind a CDN/reverse proxy
```

All switches: `WPHL_HIDE_USERS`, `WPHL_DISABLE_XMLRPC`, `WPHL_LIMIT_LOGIN`, `WPHL_MAX_FAILS`, `WPHL_LOCK_MINUTES`,
`WPHL_GENERIC_ERRORS`, `WPHL_HEADERS`, `WPHL_HIDE_VERSION`, `WPHL_CLIENT_IP_HEADER`.

**Behind a CDN** (Cloudflare, ArvanCloud, ...) every visitor arrives from the CDN's IP. Set `WPHL_CLIENT_IP_HEADER`
to the header your CDN sends — and only if the origin accepts traffic from the CDN alone — otherwise the header can be forged.

## Test

```bash
curl -s https://example.com/wp-json/wp/v2/users            # -> rest_no_route
curl -sI "https://example.com/?author=1" | grep -i location  # -> redirect to home
curl -s -d '<methodCall><methodName>system.listMethods</methodName></methodCall>' https://example.com/xmlrpc.php
# -> no wp.* methods
curl -sI https://example.com/ | grep -iE 'x-frame|nosniff|referrer'
```

## What it does not replace

Updates of core/plugins/themes, strong passwords + 2FA for admins, blocking PHP execution in `uploads/`,
a server firewall (CSF / fail2ban) and off-site backups. See the articles below.

---

## راهنمای فارسی

این فایل را در پوشه‌ی `wp-content/mu-plugins` قرار دهید؛ بدون تنظیمات و بدون افزونه‌ی سنگین، این موارد فعال می‌شود:
پنهان شدن نام کاربری مدیر، خاموش شدن XML-RPC، قفل شدن IP پس از ۸ تلاش ناموفق ورود، پیام خطای یکسان و هدرهای امنیتی.

توضیح کامل هر بخش و آموزش‌های بیشتر امن‌سازی وردپرس و سرور: [مقالات امنیت وب و سرور هرمیت وب](https://hermitweb.ir/category/security/)

طراحی و پشتیبانی امن سایت وردپرسی: [hermitweb.ir/services/web-design](https://hermitweb.ir/services/web-design/)

## License

MIT © HermitWeb
