# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> PublicEye

<!-- film -->
![Ten seconds of PublicEye: public services answer six questions about the domain of an invented travel agency](docs/about/flow.gif)

Look your organization up and see what a stranger sees.

**[Open it](https://siteq8.github.io/PublicEye/)** | [How it works](https://siteq8.github.io/PublicEye/about/) | [بالعربية](#بالعربية)
<!-- /film -->

It asks public services about a domain, an address or a name, and puts the answers in one place: DNS records, names with certificates, hosting, ports on record, mail protection and registration.

There are two parts. [The page](https://siteq8.github.io/PublicEye/) runs in the browser and has no server behind it. `publiceye.py` runs on the command line, reads more, and writes a report.

Use it only on systems you own or have written permission to test, and look people up only for lawful, defensive work.

## The page

It also opens from a clone, as `docs/index.html`. The first screen takes your domain, or shows a sample that asks nobody.

These modules show their answer on the page:

| Module | Who answers | What you learn |
|---|---|---|
| Domain check | dns.google, crt.sh, ipwho.is, internetdb.shodan.io, rdap.org, and the site itself for its headers | Records, names with certificates, hosting, ports seen open, mail protection, registration |
| Ports on record | internetdb.shodan.io | Ports, host names, known faults and products of one address, with no key |
| Mail protection | dns.google | Mail servers, SPF, DMARC, and DKIM under 10 usual names |
| User name | The 20 sites themselves | The address a user name would have on each site, and whether the site answered |
| New certificates | The public logs Tuscolo, Gouda and Eszigno | Certificates seconds after they are logged, filtered by your words in the browser |

These ones write the search for you and open it on another site, in a new tab: social media, Telegram, dark web mentions, 14 search queries for a domain, archived pages, code on GitHub, a Bitcoin address, images and a phone number.

The page of cases and indicators holds three made-up cases, labeled as demo data, and keeps what you add until you close it.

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
- The search sites do not let another page show their results, and some of them check first that you are a person.

## Tests

```bash
pip install pytest
python3 -m pytest
```

They ask nobody: a small site on your own machine stands in for the target.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 7 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), explains the public logs of certificates, and chapter 8 what SPF, DKIM and DMARC do. Look your own domain up before you read them. When a service closes or changes its answer, I correct the question here first.

PublicEye is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
ابحث عن جهتك وانظر ما يعرفه الغريب عنها.

**[افتحها](https://siteq8.github.io/PublicEye/)** | [شرحها](https://siteq8.github.io/PublicEye/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

الاستطلاع أول مراحل الهجوم في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، وهذه الصفحة تريك نصيب جهتك منه، وإذا توقفت خدمة من هذه الخدمات أو تغير جوابها أصلحت السؤال هنا ثم راجعت ما كتبته عنه.

&rlm;PublicEye من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
