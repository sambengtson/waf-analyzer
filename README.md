# WAF Analyzer

A Node.js tool for analyzing AWS Application Load Balancer (ALB) access logs to identify DoS attacks and generate AWS WAF rule recommendations.

## Features

- **Traffic Spike Analysis**: Analyzes ALB logs to identify attack patterns
  - Request rates per IP (average and peak)
  - HTTP method distribution
  - Error analysis (4xx/5xx)
  - Geographic distribution
  - User agent patterns

- **WAF Gap Analysis**: Compares attack patterns against current WAF configuration
  - Fetches current WAF rules via AWS API
  - Generates specific rate-based rule recommendations
  - Identifies geographic attack sources
  - Detects attack signatures (SQL injection, XSS, path traversal, etc.)
  - Provides prioritized implementation recommendations

## Installation

```bash
npm install
```

## Configuration

Edit the configuration values in `index.js` (lines 478-496):

```javascript
// Time range for analysis
const startTime = new Date(twoDaysAgo);
startTime.setHours(14, 0, 0, 0);
const endTime = new Date();

// AWS Configuration
const bucket = 'your-s3-bucket-name';
const awsAccountId = '123456789012';
const s3LogPrefix = 'ALB-Access-Logs/AWSLogs';

// Optional: WAF Configuration
const wafArn = 'arn:aws:wafv2:us-east-1:123456789012:regional/webacl/your-waf/uuid';
const wafName = 'your-waf-name';
```

### AWS Credentials

The tool uses the `default` AWS profile. To use a different profile, update lines 13 and 18 in `index.js`.

Ensure your AWS credentials have permissions for:
- `s3:ListBucket` and `s3:GetObject` on the log bucket
- `wafv2:GetWebACL` (if analyzing WAF configuration)

## Usage

```bash
node index.js
```

### Output Files

- `traffic-analysis.txt` - Detailed traffic spike analysis with metrics
- `waf-recommendations.txt` - WAF gap analysis and rule recommendations

## How It Works

1. **Log Collection**: Downloads and parses gzipped ALB logs from S3 for the specified date range
2. **Traffic Analysis**: Aggregates metrics by IP address and time
3. **Pattern Detection**: Identifies attack patterns and high-rate IPs
4. **WAF Analysis**: Compares findings against current WAF rules (if configured)
5. **Recommendations**: Generates specific, actionable WAF rule suggestions

## Example Recommendations

The tool provides:
- Rate-based rule thresholds calculated from actual attack data
- Geographic blocking suggestions based on attack distribution
- Pattern-based rules for detected attack signatures
- Priority ordering for rule implementation

## License

MIT
