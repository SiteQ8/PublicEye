# Changelog

## Unreleased

- New certificates are read by the page itself, from the public logs Gouda and Eszigno, which hold 84 of every hundred. The CertStream server it listened to before still accepts the connection and sends nothing. A word in Arabic is found too.
- Searches on other sites open in a new tab. SearX and TGStat do not let another page show their results, so the frames they had here stayed empty.
- Addresses of a domain are looked for with SearX. Phonebook.cz answers only those who pay now.
- The page is white and forest green now, and `about/` explains it with the answers about an invented travel agency.
- The page is laid out again, with one list of questions that shows who answers each and how much was found. It now works on a phone, where the modules could not be reached before.
- The domain check opens on a sample, so a visitor sees a result without asking anything.
- Results say what the browser really learned: a site that answers is no longer called a likely profile, and a header the browser cannot see is no longer called missing.
- Archived pages, code on GitHub and the Bitcoin address had buttons with nothing behind them. They now open the public site for what you type.
- The page for API keys is gone, because no module used a key. Keys saved by an older version can be removed under "Who is asked".
- Made-up cases use reserved addresses and `.example` names only.
- The HTML report of the command line is plain and prints well, names its findings in words, and what a target publishes is escaped in it.
- A service that does not answer is no longer shown as a record that is not there, so a domain is not said to have no SPF or DMARC because dns.google was silent.
- The command line carries the number of the page, 3.0.0. It still said 2.0.0, and wrote that in its reports.
- `-v` shows each question and what came back, also when nothing did. It did nothing before.
- `--timeout` holds for web pages and services too, not only for the certificate.
- A site that answers with an error, such as 403, is read. It was reported as one that did not answer.
- A package that is missing is named at the start, with what cannot be asked without it.

## 3.0.0, 23 March 2026

- The page is rebuilt with modules for domains, addresses, mail, user names and new certificates.
- Searches on other sites are shown inside the page: Telegram, social media, dark web mentions, phone numbers, images and email addresses.
- 14 search queries are written for a domain.
- Cases and indicators, with sample data.

## 2.0.0, 9 March 2026

- First release: eight modules on the command line, for DNS, certificates, subdomains, addresses, mail, web software, ports and user names.
- Reports in JSON, CSV and HTML.
