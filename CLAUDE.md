# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a Node.js tool for analyzing AWS Application Load Balancer (ALB) access logs stored in S3. It identifies traffic spikes, suspicious IPs, and patterns during specific time windows.

## Architecture

**Single-file application**: `index.js` contains the complete analysis logic.

**Core workflow**:
1. Lists gzipped ALB log files from S3 based on date-based prefix
2. Downloads and decompresses each log file
3. Parses ALB log format (space-delimited fields)
4. Filters logs by timestamp range
5. Aggregates statistics by IP address and time slots
6. Outputs analysis and CSV export to console

**ALB Log Format** (parsed in index.js:40-50):
- Field 0: Type (http/https/h2/ws/wss)
- Field 1: Timestamp
- Field 3: Client IP (before split)
- Field 5: Target response time
- Field 8: ELB status code
- Field 9: Target status code
- Field 12: Request URL
- Field 14: User agent

**Key metrics tracked per IP**:
- Request count
- URL distribution
- Status code distribution
- Slow requests (>5s response time)
- Unique user agents

## Running the Application

**Basic execution**:
```bash
node index.js
```

**Configuration** (edit index.js lines 118-130):
- `startTime` / `endTime`: Define the analysis window
- `bucket`: S3 bucket containing ALB logs
- `prefix`: S3 path prefix (auto-generated from date)

**AWS credentials**: Uses named profile 'default' (index.js:13). Change the profile name or credentials configuration as needed.

## Development Commands

**Install dependencies**:
```bash
npm install
```

**Run analysis**:
```bash
node index.js
```

No build step, linting, or test infrastructure is currently configured.

## Key Implementation Details

**S3 log retrieval** (index.js:17-21):
- Limited to 1000 objects per analysis
- Uses date-based prefix for efficient filtering
- Assumes logs are gzipped

**Time filtering** (index.js:41-43):
- Filters after decompression to handle logs that span the time window
- Uses ISO timestamp from ALB logs

**Memory considerations**:
- Loads all matching logs into memory for analysis
- IP statistics and time slots grow unbounded during analysis
- For very large datasets (>1000 log files or multi-hour windows), consider streaming or batching

**Output format**:
- Console logs with formatted sections
- CSV export to stdout (can redirect to file: `node index.js > results.csv`)
