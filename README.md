# Performance Metrics Plugin

Gain quick insight into the performance characteristics of your generated site. The plugin scans HTML pages under `_site/` (or a custom path) and surfaces warnings about large files, render-blocking assets, and expensive inline scripts.

## Features

- ⚡ **Asset Size Tracking** – Flag HTML files, stylesheets, and scripts that exceed configurable thresholds.
- 🖼️ **Image Overview** – Count images per page and highlight large or uncompressed assets.
- 📊 **Inline Script Heuristics** – Identify pages with significant inline JS that may delay rendering.
- 📝 **JSON Reporting** – Export metrics to JSON for CI dashboards.

## Usage

```bash
# Scan the default _site directory
hyde plugins exec performance-metrics:scan

# Scan a custom folder
hyde plugins exec performance-metrics:scan --dir=public

# Generate a JSON report
hyde plugins exec performance-metrics:scan --report=reports/perf.json

# Adjust thresholds (in KB)
hyde plugins exec performance-metrics:scan --max-html=250 --max-asset=200
```

## Metrics Captured

- HTML size (KB)
- Linked CSS total size & largest file
- Linked JS total size & largest file
- Inline script length
- Image count & largest image

## Thresholds

- `--max-html` (default: 200 KB)
- `--max-asset` (default: 150 KB for CSS/JS)
- `--max-inline` (default: 50 KB of inline JS)
- `--max-image` (default: 500 KB per image)

## License

MIT © Hyde Engineering
