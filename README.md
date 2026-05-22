# PhishGuard Backend — Суулгах заавар

## 1. Суулгах
```bash
pip install -r requirements.txt
```

## 2. Claude API key тохируулах
`app.py` файлд 12-р мөрийг өөрчлөх:
```python
CLAUDE_API_KEY = "таны-claude-api-key"
```
Эсвэл terminal-д:
```bash
# Windows
set ANTHROPIC_API_KEY=таны-key

# Mac/Linux
export ANTHROPIC_API_KEY=таны-key
```

## 3. Ажиллуулах
```bash
python app.py
```
→ http://localhost:5000 дээр ажиллана

## 4. HTML файлтай хамт ажиллуулах
`phishguard-pro.html` файлыг browser дээр нээнэ.
Backend автоматаар холбогдоно.

## API endpoints
- `POST /api/virustotal` — VirusTotal шалгах
- `POST /api/claude`     — Claude AI тайлбар
- `GET  /api/health`     — Холболт шалгах
