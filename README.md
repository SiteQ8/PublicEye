<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="PublicEye">
  </picture>
</p>
<!-- /logo -->

# PublicEye

PublicEye asks public services about a domain, an address or a name, and puts the answers in one place: DNS records, names with certificates, hosting, ports on record, mail protection and registration. You see your organization the way a stranger does.

There are two parts. [The page](https://siteq8.github.io/PublicEye/) runs in the browser and has no server behind it. `publiceye.py` runs on the command line, reads more, and writes a report.

<a href="https://siteq8.github.io/PublicEye/"><img src="docs/about/shot-en.webp" width="820" alt="The domain check: seven questions with the service that answers each one, and below them the answers for a sample domain"></a>

Use it only on systems you own or have written permission to test, and look people up only for lawful, defensive work.

## The page

Open [siteq8.github.io/PublicEye](https://siteq8.github.io/PublicEye/), or `docs/index.html` from a clone. The first screen takes your domain, or shows a sample that asks nobody.

These modules show their answer on the page:

| Module | Who answers | What you learn |
|---|---|---|
| Domain check | dns.google, crt.sh, ipwho.is, internetdb.shodan.io, rdap.org, and the site itself for its headers | Records, names with certificates, hosting, ports seen open, mail protection, registration |
| Ports on record | internetdb.shodan.io | Ports, host names, known faults and products of one address, with no key |
| Mail protection | dns.google | Mail servers, SPF, DMARC, and DKIM under 10 usual names |
| User name | The 20 sites themselves | The address a user name would have on each site, and whether the site answered |
| New certificates | certstream.calidog.io | Certificates as they are issued, filtered by your words |

These ones open a search on another site, in a frame or a new tab: social media, Telegram, dark web mentions, 14 search queries for a domain, archived pages, code on GitHub, a Bitcoin address, images and a phone number.

The page of cases and indicators holds three made up cases, labeled as demo data, and keeps what you add until you close it.

## The command line

It needs Python 3.8 or later.

```bash
git clone https://github.com/SiteQ8/PublicEye.git
cd PublicEye
pip install -r requirements.txt
python3 publiceye.py -t example.com -m domain
```

| Module | What it does | Touches the target |
|---|---|---|
| `domain` | DNS records, WHOIS, web headers with seven security headers counted, robots.txt and sitemap | Yes, its website |
| `ssl` | The certificate, its names, the protocol and the days left | Yes |
| `subdomains` | Names from crt.sh, then 80 common names tried in DNS | DNS only |
| `ip` | Reverse DNS, country and network from ip-api.com | No |
| `email` | Mail servers, provider, SPF, DMARC and 10 DKIM names | DNS only |
| `tech` | 24 signs of the software behind a page | Yes, its website |
| `ports` | Tries 23 common TCP ports | Yes |
| `social` | Asks 15 sites whether a user name has a page | No |
| `full` | Every module that suits the target | Yes, for a domain or an address |

Several modules can be named with commas between them: `-m domain,ssl,email`. Other options: `-o json`, `csv` or `html` for the report, `-v` to see each question and what came back, `--threads` and `--timeout`. Reports are written to `publiceye_reports/`, always with an HTML copy.

## Limits

- What you type on the page goes from your browser to the services in the tables, and they see your address and your question. The page called "Who is asked" lists them all.
- A browser cannot read the headers of most sites, and cannot tell a missing profile from a real one. The page says so where it matters; the command line reads the headers.
- The ports come from the last time Shodan looked, so a port on record may be closed today.
- DKIM is looked for under usual names only, so "none answered" is not proof that there is none.
- Search sites sometimes refuse to be shown in a frame. Each result has a link that opens it in a new tab.

## Tests

```bash
pip install pytest
python3 -m pytest
```

They ask nobody: a small site on your own machine stands in for the target.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

PublicEye is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Some public services close and others change their answers, so the questions in the tool are corrected, and with them what the network chapters say about mail and domain names. It adds:

- A check of mail protection: whether a domain publishes SPF, DMARC and DKIM, and whether its policy stops a forged message or only reports it (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- Fourteen search queries to try on your own domain, which show the files that have slipped out to search engines (chapter 10, Data Protection and Privacy Engineering)
- What an attacker sees before touching a single server: ports already on record and names left behind in certificates (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/PublicEye/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

صفحة وأمر بلغة بايثون يسألان الخدمات العلنية عن نطاق أو عنوان أو اسم، ويضعان الأجوبة في مكان واحد، فترى جهتك كما يراها الغريب.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تتوقف بعض الخدمات العلنية وتتغير أجوبة بعضها، فتعدل أسئلة الأداة وما يقابلها في فصل الشبكات عن أسماء النطاقات.

- ما يراه المهاجم قبل أن يلمس خادما واحدا، من منافذ رصدت من قبل وأسماء بقيت في الشهادات (الفصل 2، التهديدات والمهاجمون)
- فحص حماية البريد: هل ينشر النطاق سجلات SPF وDMARC وDKIM، وهل تمنع سياسته الرسالة المزورة أم تكتفي بالتبليغ عنها (الفصل 7، أمن الشبكات)
- 14 عبارة بحث يجربها القارئ على نطاق جهته، فيرى الملفات التي تسربت منها إلى محركات البحث (الفصل 11، أمن البيانات والخصوصية)

في [صفحة عن الأداة](https://siteq8.github.io/PublicEye/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
