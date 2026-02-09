# PhishShield AI - JavaScript Version

Advanced Phishing Detection System powered by Node.js

## Installation

### Prerequisites
- Node.js 14+ installed
- npm (comes with Node.js)

### Setup Steps

1. **Install dependencies:**
   ```bash
   npm install
   ```

2. **Start the server:**
   ```bash
   npm start
   ```

   For development with auto-reload:
   ```bash
   npm run dev
   ```

3. **Access the application:**
   Open your browser and navigate to: `http://localhost:5000`

## Features

- 🛡️ Advanced phishing URL detection
- 🚨 Real-time risk scoring (0-100 scale)
- 📊 Detailed analysis with 13+ detection methods
- 📈 Statistics and scan history tracking
- 🔄 Automatic database updates from external sources

## API Endpoints

### POST /api/scan
Scan a URL for phishing indicators.

**Request:**
```json
{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "url": "https://example.com",
  "domain": "example.com",
  "risk_score": 15,
  "status": "✅ SAFE - Legitimate URL",
  "severity": "safe",
  "is_safe": true,
  "warnings": [],
  "details": {
    "domain": "example.com",
    "has_ssl": true,
    "domain_type": "Standard TLD",
    "path_length": 1,
    "parameters": false,
    "is_ip": false,
    "shortened": false
  },
  "timestamp": "2026-02-09T12:34:56.789Z",
  "scan_id": "abc12345"
}
```

### GET /api/stats
Get scanning statistics.

**Response:**
```json
{
  "total_scans": 150,
  "phishing_detected": 45,
  "accuracy_rate": "70.0%",
  "database_size": 10,
  "last_update": "2/9/2026, 12:34:56 PM"
}
```

### GET /api/test
Run test cases on known phishing/safe URLs.

### GET /api/update-db
Manually update the phishing database.

## Risk Score Breakdown

| Score | Status | Level |
|-------|--------|-------|
| 0-19 | ✅ SAFE | Safe |
| 20-39 | 📊 LOW RISK | Low |
| 40-59 | ⚠️ SUSPICIOUS | Medium |
| 60-79 | ⚠️ HIGH RISK | High |
| 80-100 | 🚨 DANGEROUS | Danger |

## Detection Methods

The system analyzes URLs using 13+ different detection techniques:

1. URL Shorteners (bit.ly, tinyurl.com, etc.)
2. IP Address Detection
3. @ Symbol Detection
4. HTTPS/SSL Certificate Check
5. Suspicious Keyword Analysis
6. Domain Length Check
7. Hyphen Count Analysis
8. Subdomain Count Analysis
9. Special Characters Detection
10. Domain Age Simulation
11. Known Phishing Database Lookup
12. Domain Mimicking Detection
13. Punycode/International Domain Detection

## Project Structure

```
phishshield/
├── server.js              # Main Node.js Express server
├── app.py                 # Original Flask backend (legacy)
├── package.json           # Node.js dependencies
├── phishing_database.txt  # Known phishing URLs database
├── scan_log.txt          # Scan history log
├── index.html            # Homepage
├── templates/
│   └── index.html        # Web interface
└── __pycache__/          # Python cache (can be deleted)
```

## Converting from Python to JavaScript

### Changes Made:
- ✅ Flask → Express.js
- ✅ Python file I/O → Node.js fs module
- ✅ Python regex → JavaScript regex
- ✅ Python classes → JavaScript classes
- ✅ Python requests → axios
- ✅ Python urlparse → Node.js URL API
- ✅ Python hashlib → Node.js crypto module

### Key Differences:
- Routes use `.post()` and `.get()` instead of decorators
- Async/await and callbacks instead of synchronous I/O
- Environment variable handling via process.env

## Troubleshooting

**Port already in use:**
```bash
# Use a different port
PORT=3000 npm start
```

**Database not loading:**
Ensure `phishing_database.txt` exists in the project root, or it will create a default one.

**Dependencies not installing:**
```bash
rm -rf node_modules package-lock.json
npm install
```

## Performance Note

This JavaScript version performs identically to the Python version. All matching logic, scoring algorithms, and database operations are preserved from the original Flask implementation.
