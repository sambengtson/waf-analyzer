// analyze-traffic-spike.js
const { S3Client, ListObjectsV2Command, GetObjectCommand } = require('@aws-sdk/client-s3');
const { fromIni } = require('@aws-sdk/credential-providers');
const { WAFV2Client, GetWebACLCommand, ListWebACLsCommand } = require('@aws-sdk/client-wafv2');
const geoip = require('geoip-lite');
const zlib = require('zlib');
const { promisify } = require('util');
const gunzip = promisify(zlib.gunzip);
const fs = require('fs').promises;

const s3Client = new S3Client({
    region: 'us-east-1',
    credentials: fromIni({ profile: 'default' })
});

const wafClient = new WAFV2Client({
    region: 'us-east-1',
    credentials: fromIni({ profile: 'default' })
});

function getDaysInRange(startTime, endTime) {
    const days = [];
    const current = new Date(startTime.getFullYear(), startTime.getMonth(), startTime.getDate());
    const end = new Date(endTime.getFullYear(), endTime.getMonth(), endTime.getDate());

    while (current <= end) {
        days.push({
            year: current.getFullYear(),
            month: current.getMonth() + 1,
            day: current.getDate()
        });
        current.setDate(current.getDate() + 1);
    }

    return days;
}

async function analyzeTrafficSpike(bucket, prefix, startTime, endTime, ipStats = {}, timeSlots = {}) {
    let totalRequests = 0;

    const logs = await s3Client.send(new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: prefix,
        MaxKeys: 1000
    }));

    console.log(`Found ${logs.Contents?.length || 0} log files`);

    for (const obj of logs.Contents || []) {
        const data = await s3Client.send(new GetObjectCommand({
            Bucket: bucket,
            Key: obj.Key
        }));

        const body = await data.Body.transformToByteArray();
        const decompressed = await gunzip(body);
        const lines = decompressed.toString().split('\n');

        lines.forEach(line => {
            if (!line.trim()) return;

            const parts = line.split(' ');
            const timestamp = new Date(parts[1]);

            if (timestamp < startTime || timestamp > endTime) return;

            const clientIp = parts[3]?.split(':')[0];
            const targetResponseTime = parseFloat(parts[5]) || 0;
            const elbStatusCode = parts[8];
            const targetStatusCode = parts[9];
            const requestUrl = parts[12];
            const userAgent = parts[14];

            totalRequests++;

            // Extract additional fields
            const requestLine = parts[13]; // "GET http://example.com:80/path HTTP/1.1"
            const httpMethod = requestLine?.split(' ')[0] || 'UNKNOWN';
            const requestPath = requestUrl?.split('?')[0] || requestUrl; // Path without query string

            // Track by IP
            if (!ipStats[clientIp]) {
                ipStats[clientIp] = {
                    count: 0,
                    urls: {},
                    statusCodes: {},
                    slowRequests: 0,
                    userAgents: new Set(),
                    httpMethods: {},
                    errors4xx: 0,
                    errors5xx: 0,
                    requestPaths: {},
                    requestsByMinute: {},
                    firstSeen: timestamp,
                    lastSeen: timestamp
                };
            }

            ipStats[clientIp].count++;
            ipStats[clientIp].urls[requestUrl] = (ipStats[clientIp].urls[requestUrl] || 0) + 1;
            ipStats[clientIp].statusCodes[elbStatusCode] = (ipStats[clientIp].statusCodes[elbStatusCode] || 0) + 1;
            ipStats[clientIp].httpMethods[httpMethod] = (ipStats[clientIp].httpMethods[httpMethod] || 0) + 1;
            ipStats[clientIp].requestPaths[requestPath] = (ipStats[clientIp].requestPaths[requestPath] || 0) + 1;

            if (targetResponseTime > 5) ipStats[clientIp].slowRequests++;
            if (userAgent !== '-') ipStats[clientIp].userAgents.add(userAgent);

            // Track error types
            const statusCode = parseInt(elbStatusCode);
            if (statusCode >= 400 && statusCode < 500) ipStats[clientIp].errors4xx++;
            if (statusCode >= 500) ipStats[clientIp].errors5xx++;

            // Track requests per minute for this IP
            const minuteKey = timestamp.toISOString().substring(0, 16);
            ipStats[clientIp].requestsByMinute[minuteKey] = (ipStats[clientIp].requestsByMinute[minuteKey] || 0) + 1;

            // Update time range
            if (timestamp < ipStats[clientIp].firstSeen) ipStats[clientIp].firstSeen = timestamp;
            if (timestamp > ipStats[clientIp].lastSeen) ipStats[clientIp].lastSeen = timestamp;

            // Track by minute
            const timeKey = timestamp.toISOString().substring(0, 16);
            timeSlots[timeKey] = (timeSlots[timeKey] || 0) + 1;
        });
    }

    return { ipStats, timeSlots, totalRequests };
}

async function printResults(ipStats, timeSlots, totalRequests) {
    let output = '';
    const log = (msg) => {
        console.log(msg);
        output += msg + '\n';
    };

    log('\n=== Traffic Spike Analysis ===');
    log(`Total Requests: ${totalRequests}`);
    log(`Unique IPs: ${Object.keys(ipStats).length}`);

    // Requests per minute
    log('\n=== Requests Per Minute ===');
    Object.entries(timeSlots)
        .sort((a, b) => a[0].localeCompare(b[0]))
        .forEach(([time, count]) => {
            log(`${time}: ${count} requests`);
        });

    // Top IPs
    log('\n=== Top 50 IPs by Request Count ===');
    const sortedIps = Object.entries(ipStats)
        .sort((a, b) => b[1].count - a[1].count)
        .slice(0, 50);

    sortedIps.forEach(([ip, stats]) => {
        // Calculate request rate (requests per minute)
        const durationMinutes = (stats.lastSeen - stats.firstSeen) / (1000 * 60) || 1;
        const requestRate = (stats.count / durationMinutes).toFixed(2);
        const peakRequestsPerMinute = Math.max(...Object.values(stats.requestsByMinute));

        log(`\n${ip}: ${stats.count} requests`);
        log(`  Average Rate: ${requestRate} req/min`);
        log(`  Peak Rate: ${peakRequestsPerMinute} req/min`);
        log(`  Duration: ${durationMinutes.toFixed(2)} minutes`);
        log(`  HTTP Methods: ${JSON.stringify(stats.httpMethods)}`);
        log(`  Status Codes: ${JSON.stringify(stats.statusCodes)}`);
        log(`  4xx Errors: ${stats.errors4xx}`);
        log(`  5xx Errors: ${stats.errors5xx}`);
        log(`  Slow Requests (>5s): ${stats.slowRequests}`);
        log(`  Unique URLs: ${Object.keys(stats.urls).length}`);
        log(`  Unique Paths: ${Object.keys(stats.requestPaths).length}`);
        log(`  User Agents: ${stats.userAgents.size}`);

        // Show top URLs for this IP
        const topUrls = Object.entries(stats.urls)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 5);
        log('  Top URLs:');
        topUrls.forEach(([url, count]) => log(`    ${count}x ${url}`));
    });

    // Export CSV
    log('\n=== CSV Export ===');
    log('IP,RequestCount,AvgRate,PeakRate,4xxErrors,5xxErrors,SlowRequests,UniqueURLs,StatusCodes');
    sortedIps.forEach(([ip, stats]) => {
        const durationMinutes = (stats.lastSeen - stats.firstSeen) / (1000 * 60) || 1;
        const requestRate = (stats.count / durationMinutes).toFixed(2);
        const peakRequestsPerMinute = Math.max(...Object.values(stats.requestsByMinute));
        log(`${ip},${stats.count},${requestRate},${peakRequestsPerMinute},${stats.errors4xx},${stats.errors5xx},${stats.slowRequests},${Object.keys(stats.urls).length},"${JSON.stringify(stats.statusCodes)}"`);
    });

    // Write to file
    await fs.writeFile('traffic-analysis.txt', output);
    console.log('\n✓ Analysis written to traffic-analysis.txt');

    return sortedIps; // Return for WAF analysis
}

async function analyzeWAFGaps(ipStats, totalRequests, wafArn = null, wafName = null) {
    let output = '';
    const log = (msg) => {
        console.log(msg);
        output += msg + '\n';
    };

    log('\n=== WAF Gap Analysis for DoS Attack ===\n');
    log(`Analysis Date: ${new Date().toISOString()}`);
    log(`Total Requests Analyzed: ${totalRequests}`);
    log(`Unique IPs: ${Object.keys(ipStats).length}\n`);

    // 1. Fetch current WAF configuration
    let webACL = null;
    try {
        if (wafArn && wafName) {
            const parts = wafArn.split('/');
            const id = parts[parts.length - 1];
            const scope = wafArn.includes('regional') ? 'REGIONAL' : 'CLOUDFRONT';

            const response = await wafClient.send(new GetWebACLCommand({
                Name: wafName,
                Scope: scope,
                Id: id
            }));
            webACL = response.WebACL;

            log('=== Current WAF Configuration ===');
            log(`WAF Name: ${webACL.Name}`);
            log(`WAF ARN: ${webACL.ARN}`);
            log(`Default Action: ${webACL.DefaultAction.Allow ? 'ALLOW' : 'BLOCK'}`);
            log(`Number of Rules: ${webACL.Rules?.length || 0}\n`);

            if (webACL.Rules && webACL.Rules.length > 0) {
                log('Current Rules:');
                webACL.Rules.forEach((rule, idx) => {
                    log(`  ${idx + 1}. ${rule.Name} (Priority: ${rule.Priority})`);
                    if (rule.Statement?.RateBasedStatement) {
                        log(`     - Rate-based: ${rule.Statement.RateBasedStatement.Limit} req/5min`);
                    }
                });
                log('');
            }
        } else {
            log('⚠ No WAF ARN provided - skipping current configuration fetch\n');
        }
    } catch (error) {
        log(`⚠ Error fetching WAF configuration: ${error.message}\n`);
    }

    // 2. Analyze geographic distribution
    log('=== Geographic Distribution Analysis ===');
    const countryStats = {};
    const ipList = Object.entries(ipStats);

    ipList.forEach(([ip, stats]) => {
        const geo = geoip.lookup(ip);
        const country = geo?.country || 'Unknown';
        if (!countryStats[country]) {
            countryStats[country] = { ips: 0, requests: 0 };
        }
        countryStats[country].ips++;
        countryStats[country].requests += stats.count;
    });

    const sortedCountries = Object.entries(countryStats)
        .sort((a, b) => b[1].requests - a[1].requests)
        .slice(0, 10);

    log('Top Countries by Request Volume:');
    sortedCountries.forEach(([country, stats]) => {
        const percentage = ((stats.requests / totalRequests) * 100).toFixed(2);
        log(`  ${country}: ${stats.requests} requests (${percentage}%) from ${stats.ips} IPs`);
    });
    log('');

    // 3. Analyze attack patterns
    log('=== Attack Pattern Analysis ===');

    // Identify high-rate attackers
    const highRateIPs = ipList
        .map(([ip, stats]) => {
            const durationMinutes = (stats.lastSeen - stats.firstSeen) / (1000 * 60) || 1;
            const avgRate = stats.count / durationMinutes;
            const peakRate = Math.max(...Object.values(stats.requestsByMinute));
            return { ip, stats, avgRate, peakRate };
        })
        .filter(item => item.avgRate > 10 || item.peakRate > 50) // Threshold: >10 avg or >50 peak
        .sort((a, b) => b.peakRate - a.peakRate);

    log(`High-Rate Attack IPs: ${highRateIPs.length}`);
    log('Top 10 High-Rate Attackers:');
    highRateIPs.slice(0, 10).forEach(({ ip, avgRate, peakRate }) => {
        const geo = geoip.lookup(ip);
        log(`  ${ip} (${geo?.country || 'Unknown'}): avg ${avgRate.toFixed(1)} req/min, peak ${peakRate} req/min`);
    });
    log('');

    // Analyze attack signatures
    log('=== Attack Signature Analysis ===');

    // Common attack patterns in URLs
    const suspiciousPatterns = {
        'SQL Injection': /(\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|--|\/\*|\*\/)/i,
        'XSS Attempts': /(<script|javascript:|onerror=|onload=|eval\()/i,
        'Path Traversal': /(\.\.\/|\.\.\\|etc\/passwd|windows\/win\.ini)/i,
        'Command Injection': /(\||;|`|\$\(|>\&)/,
        'Admin Access': /(\/admin|\/wp-admin|\/phpmyadmin|\/administrator)/i,
        'API Abuse': /(\/api\/|\/graphql|\/v1\/)/i
    };

    const patternMatches = {};
    Object.keys(suspiciousPatterns).forEach(pattern => {
        patternMatches[pattern] = { count: 0, ips: new Set() };
    });

    ipList.forEach(([ip, stats]) => {
        Object.entries(stats.urls).forEach(([url]) => {
            Object.entries(suspiciousPatterns).forEach(([patternName, regex]) => {
                if (regex.test(url)) {
                    patternMatches[patternName].count++;
                    patternMatches[patternName].ips.add(ip);
                }
            });
        });
    });

    Object.entries(patternMatches).forEach(([pattern, data]) => {
        if (data.count > 0) {
            log(`  ${pattern}: ${data.count} requests from ${data.ips.size} IPs`);
        }
    });
    log('');

    // Analyze HTTP methods
    const methodStats = {};
    ipList.forEach(([ip, stats]) => {
        Object.entries(stats.httpMethods).forEach(([method, count]) => {
            methodStats[method] = (methodStats[method] || 0) + count;
        });
    });

    log('HTTP Method Distribution:');
    Object.entries(methodStats)
        .sort((a, b) => b[1] - a[1])
        .forEach(([method, count]) => {
            const percentage = ((count / totalRequests) * 100).toFixed(2);
            log(`  ${method}: ${count} requests (${percentage}%)`);
        });
    log('');

    // Analyze User Agents
    const botPatterns = /(bot|crawler|spider|scraper|curl|wget|python|java|go-http|scanner)/i;
    let botRequests = 0;
    let noUserAgentRequests = 0;

    ipList.forEach(([ip, stats]) => {
        if (stats.userAgents.size === 0) {
            noUserAgentRequests += stats.count;
        } else {
            stats.userAgents.forEach(ua => {
                if (botPatterns.test(ua)) {
                    botRequests += stats.count;
                }
            });
        }
    });

    log('User Agent Analysis:');
    log(`  Bot/Scanner User Agents: ${botRequests} requests (${((botRequests/totalRequests)*100).toFixed(2)}%)`);
    log(`  Missing User Agent: ${noUserAgentRequests} requests (${((noUserAgentRequests/totalRequests)*100).toFixed(2)}%)`);
    log('');

    // 4. Generate recommendations
    log('=== WAF Rule Recommendations ===\n');

    // Rate-based rules
    log('1. RATE-BASED RULES');
    log('   Recommendation: Implement rate limiting to prevent DoS attacks\n');

    if (highRateIPs.length > 0) {
        const medianPeakRate = highRateIPs[Math.floor(highRateIPs.length / 2)].peakRate;
        const recommendedLimit = Math.max(100, Math.floor(medianPeakRate * 0.5)); // 50% of median peak

        log(`   Suggested Rate Limit: ${recommendedLimit} requests per 5 minutes per IP`);
        log(`   Rationale: Attack peak rates ranged from ${highRateIPs[highRateIPs.length-1].peakRate.toFixed(0)} to ${highRateIPs[0].peakRate.toFixed(0)} req/min`);
        log(`              Setting limit at ${recommendedLimit} req/5min (${(recommendedLimit/5).toFixed(0)} req/min) blocks attack traffic`);
        log(`              while allowing legitimate bursts\n`);

        log('   Implementation:');
        log('   - Create a rate-based rule with the threshold above');
        log('   - Action: Block or Challenge (CAPTCHA)');
        log('   - Scope: All requests or specific URI paths if pattern identified\n');
    }

    // Geographic restrictions
    log('2. GEOGRAPHIC RESTRICTIONS');
    const topAttackCountries = sortedCountries
        .filter(([country]) => country !== 'Unknown')
        .slice(0, 5);

    if (topAttackCountries.length > 0) {
        const topCountryPercentage = (topAttackCountries[0][1].requests / totalRequests) * 100;

        if (topCountryPercentage > 50) {
            log(`   ⚠ HIGH PRIORITY: ${topAttackCountries[0][0]} accounts for ${topCountryPercentage.toFixed(1)}% of attack traffic\n`);
            log('   Recommendation: Consider geographic blocking if traffic from this region is unexpected\n');
            log('   Top Attack Countries:');
            topAttackCountries.forEach(([country, stats]) => {
                const pct = ((stats.requests / totalRequests) * 100).toFixed(1);
                log(`   - ${country}: ${pct}% (${stats.requests} requests from ${stats.ips} IPs)`);
            });
            log('\n   Implementation:');
            log('   - Create a geo-match rule for high-risk countries');
            log('   - Action: Block or Challenge based on business requirements');
            log('   - Important: Verify legitimate users are not affected\n');
        } else {
            log('   No single country dominates attack traffic - geographic blocking may not be effective\n');
        }
    }

    // Pattern-based rules
    log('3. STRING/REGEX PATTERN RULES');
    const significantPatterns = Object.entries(patternMatches)
        .filter(([_, data]) => data.count > totalRequests * 0.01); // >1% of requests

    if (significantPatterns.length > 0) {
        log('   Detected attack patterns that should be blocked:\n');
        significantPatterns.forEach(([pattern, data]) => {
            const percentage = ((data.count / totalRequests) * 100).toFixed(2);
            log(`   - ${pattern}: ${data.count} requests (${percentage}%) from ${data.ips.size} IPs`);
        });
        log('\n   Implementation:');
        log('   - Create string/regex match rules for detected patterns');
        log('   - Target: URI path, query string, or request body');
        log('   - Action: Block\n');
    } else {
        log('   No significant attack patterns detected in URLs\n');
    }

    // Additional recommendations
    log('4. ADDITIONAL RECOMMENDATIONS\n');

    if (botRequests > totalRequests * 0.3) {
        log('   - Bot/Scanner Traffic: High bot activity detected');
        log('     → Implement AWS Managed Rule: Bot Control');
        log('     → Consider adding CAPTCHA challenge for suspicious user agents\n');
    }

    if (noUserAgentRequests > totalRequests * 0.1) {
        log('   - Missing User Agent: Significant requests without user agent');
        log('     → Block requests with empty or missing User-Agent header\n');
    }

    const methodsToBlock = Object.entries(methodStats)
        .filter(([method, count]) => ['PUT', 'DELETE', 'PATCH', 'OPTIONS'].includes(method) && count > 0);

    if (methodsToBlock.length > 0) {
        log('   - HTTP Method Filtering: Unusual methods detected');
        methodsToBlock.forEach(([method, count]) => {
            log(`     → ${method}: ${count} requests`);
        });
        log('     Consider blocking these methods if not needed by your application\n');
    }

    log('5. PRIORITY ORDER FOR IMPLEMENTATION\n');
    log('   Priority 1 (Immediate): Rate-based rule - Prevents ongoing DoS');
    log('   Priority 2 (High): Bot Control - Reduces automated attack traffic');
    log('   Priority 3 (Medium): Geographic restrictions - If pattern identified');
    log('   Priority 4 (Low): Pattern-based rules - Addresses specific attack vectors\n');

    log('=== End of WAF Analysis ===\n');

    // Write to file
    await fs.writeFile('waf-recommendations.txt', output);
    console.log('✓ WAF analysis written to waf-recommendations.txt\n');
}

// Adjust to 48 hours ago + your incident time
const now = new Date();
const twoDaysAgo = new Date(now - 72 * 60 * 60 * 1000);

// Example: incident was 2pm-2:30pm 48 hours ago
const startTime = new Date(twoDaysAgo);
startTime.setHours(14, 0, 0, 0);

const endTime = new Date();

console.log(`Analyzing from ${startTime.toISOString()} to ${endTime.toISOString()}`);

// Update these with your AWS configuration
const bucket = 'your-s3-bucket-name';
const awsAccountId = '123456789012'; // Your AWS account ID
const s3LogPrefix = 'ALB-Access-Logs/AWSLogs'; // Base path for ALB logs in S3

// WAF Configuration (optional - leave null to skip WAF config fetch)
const wafArn = null; // e.g., 'arn:aws:wafv2:us-east-1:123456789012:regional/webacl/your-waf-name/uuid'
const wafName = null; // e.g., 'your-waf-name'

(async () => {
    const days = getDaysInRange(startTime, endTime);
    console.log(`\nAnalyzing ${days.length} day(s)...`);

    let ipStats = {};
    let timeSlots = {};
    let totalRequests = 0;

    for (const { year, month, day } of days) {
        const prefix = `${s3LogPrefix}/${awsAccountId}/elasticloadbalancing/us-east-1/${year}/${String(month).padStart(2, '0')}/${String(day).padStart(2, '0')}/`;
        console.log(`\nProcessing day: ${year}/${String(month).padStart(2, '0')}/${String(day).padStart(2, '0')}`);

        const result = await analyzeTrafficSpike(bucket, prefix, startTime, endTime, ipStats, timeSlots);
        ipStats = result.ipStats;
        timeSlots = result.timeSlots;
        totalRequests += result.totalRequests;
    }

    // Print traffic analysis and write to file
    await printResults(ipStats, timeSlots, totalRequests);

    // Analyze WAF gaps and generate recommendations
    await analyzeWAFGaps(ipStats, totalRequests, wafArn, wafName);
})().catch(console.error);
