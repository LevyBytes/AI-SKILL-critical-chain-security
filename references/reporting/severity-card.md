# Severity card

A severity card is a 1280 x 480 image that summarizes a scored finding for an advisory, a report attachment or a research disclosure. GitHub strips inline SVG and scripts from Markdown, so share the card as a PNG and give it alt text.

## Inputs

- A receipt written by `calculate_severity.py`, for one vector or a severity case. The renderer recomputes the receipt hash and refuses an edited receipt; a case receipt shows its selected vector.
- A card spec; start from [the example](../../assets/cvss-card.example.json).

| Field | Content |
| --- | --- |
| `assessment` | Whose score it is: `reporter`, `vendor`, `cna` or `platform`. |
| `title` | The finding in at most 40 characters. |
| `subtitle` | Effect, versions and weakness in at most 90 characters. |
| `left_title` and `left_rows` | A panel of up to 16 short rows, such as the proof's result block: key up to 6 characters, value up to 22. |
| `facts` | Up to 10 rows beside the score, such as weakness, range, proof, conditions, calculator and vendor status: key up to 12 characters, value up to 18. |

Each row may set `tone` to `plain`, `good`, `bad`, `warn` or `muted`. The renderer refuses longer text instead of letting the card overflow.

## Render

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\render_cvss_card.py' --receipt '<RECEIPT_JSON>' --spec '<CARD_JSON>' `
  --output '<CARD_HTML>' --png '<CARD_PNG>' --browser '<CHROMIUM_FAMILY_BROWSER>'
```

The command writes the HTML from [the card template](../../assets/cvss-card.template.html) and prints matching alt text. With `--png` and `--browser`, it captures a 2560 x 960 PNG headless, with a throwaway browser profile and no window. Without a browser, open the HTML at a 1280 x 480 viewport and capture that.

## What the card shows

The metric chips come from the vector: red for values that favor the attacker, amber for values that limit the attacker or record partial impact, grey for no impact. The score panel places a marker on the 0 to 10 scale in the severity color, and the eyebrow names the CVSS version and whose assessment it is.

## Rules

- Label the assessment truthfully, and never present a reporter's score as the vendor's or imply a CVE that does not exist.
- Show deployment conditions and the vendor's position when they are known, such as a fact row for the condition and one for the response.
- Use only synthetic or published values; no secrets, personal data or unreleased details of an embargoed report.
- Publish the alt text with the image.
