#!/usr/bin/env node

import { createClient } from '@supabase/supabase-js';
import { exec } from 'child_process';
import { promisify } from 'util';
import pLimit from 'p-limit';
import ora from 'ora';
import chalk from 'chalk';
import dotenv from 'dotenv';
import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';

// Load environment variables
dotenv.config();

const execAsync = promisify(exec);

// Initialize Supabase client
const supabase = createClient(
    process.env.SUPABASE_URL || '',
    process.env.SUPABASE_ANON_KEY || ''
);

// Configuration
const CONFIG = {
    CONCURRENT_SCANS: 1,
    SCAN_TIMEOUT: 300000, // 5 minutes per scan
    RETRY_ATTEMPTS: 3,
    SAVE_RAW_RESULTS: true,
    PULL_BEFORE_SCAN: process.env.PULL_BEFORE_SCAN !== 'false', // Pull images before scanning
    USE_FALLBACK: process.env.USE_FALLBACK === 'true', // Disabled by default now
    SCAN_MODE: process.env.SCAN_MODE || 'both', // 'upstream', 'ric', or 'both'
};

class VulnerabilityScanner {
    constructor() {
        this.limit = pLimit(CONFIG.CONCURRENT_SCANS);
        this.sessionId = crypto.randomUUID(); // Unique session ID for this scan run
        this.scanHistory = {
            started_at: new Date().toISOString(),
            scan_type: CONFIG.SCAN_MODE,
            total_images_scanned: 0,
            successful_scans: 0,
            failed_scans: 0,
            ric_fallback_count: 0,
            errors: []
        };
        this.registryAuth = new Map(); // Cache for registry authentication
    }

    /**
     * Validate if an image exists and is accessible
     */
    async validateImage(imagePath) {
        try {
            // First try to inspect if it exists locally
            const { stdout } = await execAsync(`docker image inspect ${imagePath} 2>/dev/null || echo "NOT_FOUND"`, {
                timeout: 5000
            });

            if (!stdout.includes('NOT_FOUND')) {
                return { valid: true, exists_locally: true };
            }

            // Try to pull manifest only (lightweight check)
            const manifestCmd = `docker manifest inspect ${imagePath} 2>&1`;
            const { stdout: manifestOut, stderr: manifestErr } = await execAsync(manifestCmd, {
                timeout: 10000
            }).catch(err => ({ stdout: '', stderr: err.message }));

            if (manifestOut && !manifestErr) {
                return { valid: true, exists_locally: false, needs_pull: true };
            }

            // Check if it's an authentication error
            if (manifestErr && manifestErr.includes('unauthorized')) {
                return {
                    valid: false,
                    error: 'Authentication required',
                    needs_auth: true
                };
            }

            return {
                valid: false,
                error: manifestErr || 'Image not found'
            };

        } catch (error) {
            return {
                valid: false,
                error: error.message
            };
        }
    }

    /**
     * Pull an image if needed
     */
    async pullImage(imagePath, spinner) {
        if (!CONFIG.PULL_BEFORE_SCAN) {
            return { success: true, skipped: true };
        }

        try {
            spinner.text = `Pulling ${imagePath}...`;

            // Check if we need authentication
            const registryUrl = this.extractRegistryUrl(imagePath);
            const auth = await this.getRegistryAuth(registryUrl);

            if (auth) {
                // Login to registry if we have credentials
                await this.dockerLogin(auth);
            }

            const { stdout, stderr } = await execAsync(`docker pull ${imagePath}`, {
                timeout: 120000, // 2 minutes for pull
                maxBuffer: 10 * 1024 * 1024
            });

            return { success: true, output: stdout };
        } catch (error) {
            // Don't fail the scan if pull fails but image exists locally
            const validation = await this.validateImage(imagePath);
            if (validation.valid && validation.exists_locally) {
                return { success: true, used_local: true };
            }

            return {
                success: false,
                error: error.message
            };
        }
    }

    /**
     * Extract registry URL from image path
     */
    extractRegistryUrl(imagePath) {
        // Handle different image path formats
        if (imagePath.includes('/')) {
            const parts = imagePath.split('/');
            if (parts[0].includes('.') || parts[0].includes(':')) {
                return parts[0];
            }
        }
        return 'docker.io'; // Default Docker Hub
    }

    /**
     * Get registry authentication from database
     */
    async getRegistryAuth(registryUrl) {
        // Check cache first
        if (this.registryAuth.has(registryUrl)) {
            return this.registryAuth.get(registryUrl);
        }

        try {
            const { data, error } = await supabase
                .from('registry_auth')
                .select('*')
                .eq('registry_url', registryUrl)
                .eq('is_active', true)
                .single();

            if (data) {
                // Cache the auth
                this.registryAuth.set(registryUrl, data);
                return data;
            }
        } catch (error) {
            // No auth configured for this registry
        }

        return null;
    }

    /**
     * Docker login for private registries
     */
    async dockerLogin(auth) {
        try {
            let loginCmd;

            switch (auth.auth_type) {
                case 'basic':
                    // Decrypt password (implement your decryption method)
                    const password = this.decrypt(auth.password_encrypted);
                    loginCmd = `echo '${password}' | docker login ${auth.registry_url} -u ${auth.username} --password-stdin`;
                    break;

                case 'token':
                    const token = this.decrypt(auth.token_encrypted);
                    loginCmd = `echo '${token}' | docker login ${auth.registry_url} --password-stdin`;
                    break;

                case 'aws_ecr':
                    // AWS ECR requires special handling
                    const awsRegion = auth.aws_region;
                    loginCmd = `aws ecr get-login-password --region ${awsRegion} | docker login --username AWS --password-stdin ${auth.registry_url}`;
                    break;

                default:
                    return false;
            }

            await execAsync(loginCmd, { timeout: 10000 });
            return true;
        } catch (error) {
            console.error(chalk.yellow(`Failed to login to ${auth.registry_url}: ${error.message}`));
            return false;
        }
    }

    /**
     * Simple decryption placeholder - implement proper encryption/decryption
     */
    decrypt(encrypted) {
        // TODO: Implement proper decryption using a key management service
        // For now, this is a placeholder
        return encrypted;
    }

    /**
     * Fetch active images from the registry
     */
    async fetchImageRegistry() {
        const spinner = ora('Fetching image registry...').start();

        try {
            const { data, error } = await supabase
                .from('image_registry')
                .select('*')
                .eq('is_active', true);

            if (error) throw error;

            spinner.succeed(`Found ${data.length} active images to scan`);
            return data;
        } catch (error) {
            spinner.fail('Failed to fetch image registry');
            throw error;
        }
    }

    /**
     * Run Trivy scan on an image
     */
    async scanImage(imagePath, imageName) {
        const startTime = Date.now();
        const tempFile = `/tmp/trivy-${Date.now()}.json`;

        try {
            // Validate and pull image if needed
            const validation = await this.validateImage(imagePath);

            if (!validation.valid && !CONFIG.USE_FALLBACK) {
                throw new Error(`Image validation failed: ${validation.error}`);
            }

            if (validation.needs_pull) {
                const pullResult = await this.pullImage(imagePath, ora());
                if (!pullResult.success && !CONFIG.USE_FALLBACK) {
                    throw new Error(`Failed to pull image: ${pullResult.error}`);
                }
            }

            // Get Trivy DB version
            const { stdout: dbVersion } = await execAsync('trivy --version', {
                timeout: 10000
            });

            // Run Trivy scan with timeout
            const scanCommand = `trivy image --quiet --format json --output ${tempFile} --timeout ${CONFIG.SCAN_TIMEOUT / 1000}s ${imagePath}`;

            await execAsync(scanCommand, {
                timeout: CONFIG.SCAN_TIMEOUT,
                maxBuffer: 50 * 1024 * 1024 // 50MB buffer
            });

            // Read and process results
            const rawJson = await fs.readFile(tempFile, 'utf8');
            const results = JSON.parse(rawJson);

            // Count vulnerabilities by severity
            const counts = {
                CRITICAL: 0,
                HIGH: 0,
                MEDIUM: 0,
                LOW: 0,
                UNKNOWN: 0
            };

            if (results.Results) {
                results.Results.forEach(result => {
                    if (result.Vulnerabilities) {
                        result.Vulnerabilities.forEach(vuln => {
                            const severity = vuln.Severity || 'UNKNOWN';
                            counts[severity] = (counts[severity] || 0) + 1;
                        });
                    }
                });
            }

            // Clean up temp file
            await fs.unlink(tempFile).catch(() => { });

            return {
                success: true,
                critical_count: counts.CRITICAL,
                high_count: counts.HIGH,
                medium_count: counts.MEDIUM,
                low_count: counts.LOW,
                unknown_count: counts.UNKNOWN,
                scan_duration_ms: Date.now() - startTime,
                trivy_db_version: dbVersion.trim(),
                raw_json: CONFIG.SAVE_RAW_RESULTS ? results : null
            };

        } catch (error) {
            // Clean up temp file on error
            await fs.unlink(tempFile).catch(() => { });

            return {
                success: false,
                error: error.message,
                scan_duration_ms: Date.now() - startTime
            };
        }
    }

    /**
     * Save scan results to Supabase
     */
    async saveScanResults(registryId, imageName, imageTag, fullPath, scanResults, tableName) {
        try {
            const { data, error } = await supabase
                .from(tableName)
                .insert({
                    registry_id: registryId,
                    image_name: imageName,
                    image_tag: imageTag,
                    full_image_path: fullPath,
                    critical_count: scanResults.critical_count || 0,
                    high_count: scanResults.high_count || 0,
                    medium_count: scanResults.medium_count || 0,
                    low_count: scanResults.low_count || 0,
                    unknown_count: scanResults.unknown_count || 0,
                    trivy_db_version: scanResults.trivy_db_version,
                    scan_duration_ms: scanResults.scan_duration_ms,
                    raw_json: scanResults.raw_json,
                    scan_date: new Date().toISOString(),
                    scan_session_id: this.sessionId // Add session ID
                })
                .select()
                .single();

            if (error) throw error;

            return { success: true, data };
        } catch (error) {
            console.error(chalk.red(`  ✗ Failed to save: ${error.message}`));
            return { success: false, error: error.message };
        }
    }

    /**
     * Save vulnerability comparison to database
     */
    async saveComparison(registryId, upstreamVulnId, ricVulnId, upstreamResults, ricResults) {
        try {
            // Calculate reductions
            const upstreamTotal = (upstreamResults.critical_count || 0) + (upstreamResults.high_count || 0) +
                (upstreamResults.medium_count || 0) + (upstreamResults.low_count || 0);
            const ricTotal = (ricResults.critical_count || 0) + (ricResults.high_count || 0) +
                (ricResults.medium_count || 0) + (ricResults.low_count || 0);

            const totalReduction = upstreamTotal - ricTotal;
            const reductionPercentage = upstreamTotal > 0 ?
                Math.round((totalReduction / upstreamTotal) * 100 * 100) / 100 : 0;

            const { data, error } = await supabase
                .from('vulnerability_comparisons')
                .insert({
                    registry_id: registryId,
                    upstream_vuln_id: upstreamVulnId,
                    ric_vuln_id: ricVulnId,
                    critical_reduction: (upstreamResults.critical_count || 0) - (ricResults.critical_count || 0),
                    high_reduction: (upstreamResults.high_count || 0) - (ricResults.high_count || 0),
                    medium_reduction: (upstreamResults.medium_count || 0) - (ricResults.medium_count || 0),
                    low_reduction: (upstreamResults.low_count || 0) - (ricResults.low_count || 0),
                    total_reduction: totalReduction,
                    reduction_percentage: reductionPercentage,
                    comparison_date: new Date().toISOString(),
                    scan_session_id: this.sessionId // Add session ID
                })
                .select()
                .single();

            if (error) {
                console.error(chalk.yellow(`  ⚠ Failed to save comparison: ${error.message}`));
                return { success: false, error: error.message };
            }

            return { success: true, data };
        } catch (error) {
            console.error(chalk.red(`  ✗ Failed to save comparison: ${error.message}`));
            return { success: false, error: error.message };
        }
    }

    /**
     * Process a single image (scan both upstream and RIC based on mode)
     */
    async processImage(imageRecord) {
        const spinner = ora(`Processing ${imageRecord.image_name}...`).start();

        try {
            const results = {};

            // Parse image paths
            const upstreamParts = imageRecord.upstream_image.split(':');
            const ricParts = imageRecord.ric_image.split(':');
            const upstreamName = upstreamParts[0];
            const upstreamTag = upstreamParts[1] || 'latest';
            const ricName = ricParts[0];
            const ricTag = ricParts[1] || 'latest';

            // Scan upstream if needed
            if (CONFIG.SCAN_MODE === 'upstream' || CONFIG.SCAN_MODE === 'both') {
                spinner.text = `Scanning upstream: ${imageRecord.upstream_image}`;
                const upstreamResults = await this.scanImage(imageRecord.upstream_image, upstreamName);

                if (!upstreamResults.success) {
                    throw new Error(`Upstream scan failed: ${upstreamResults.error}`);
                }

                const upstreamSaveResult = await this.saveScanResults(
                    imageRecord.id,
                    upstreamName,
                    upstreamTag,
                    imageRecord.upstream_image,
                    upstreamResults,
                    'upstream_vulns'
                );

                if (!upstreamSaveResult.success) {
                    throw new Error(`Failed to save upstream results: ${upstreamSaveResult.error}`);
                }

                results.upstream = { results: upstreamResults, saved: upstreamSaveResult };
            }

            // Scan RIC if needed
            if (CONFIG.SCAN_MODE === 'ric' || CONFIG.SCAN_MODE === 'both') {
                spinner.text = `Scanning RIC: ${imageRecord.ric_image}`;
                const ricResults = await this.scanImage(imageRecord.ric_image, ricName);

                if (!ricResults.success && !CONFIG.USE_FALLBACK) {
                    throw new Error(`RIC scan failed: ${ricResults.error}`);
                }

                const ricSaveResult = await this.saveScanResults(
                    imageRecord.id,
                    ricName,
                    ricTag,
                    imageRecord.ric_image,
                    ricResults,
                    'ric_vulns'
                );

                if (!ricSaveResult.success) {
                    throw new Error(`Failed to save RIC results: ${ricSaveResult.error}`);
                }

                results.ric = { results: ricResults, saved: ricSaveResult };
            }

            // Save comparison if both scans completed
            if (results.upstream && results.ric) {
                await this.saveComparison(
                    imageRecord.id,
                    results.upstream.saved.data.id,
                    results.ric.saved.data.id,
                    results.upstream.results,
                    results.ric.results
                );

                // Calculate and display reduction
                const upstreamTotal = results.upstream.results.critical_count + results.upstream.results.high_count;
                const ricTotal = results.ric.results.critical_count + results.ric.results.high_count;
                const reduction = upstreamTotal - ricTotal;
                const percentage = upstreamTotal > 0 ? Math.round((reduction / upstreamTotal) * 100) : 0;

                spinner.succeed(
                    `${imageRecord.image_name}: ` +
                    chalk.red(`${upstreamTotal} vulns`) +
                    ' → ' +
                    chalk.green(`${ricTotal} vulns`) +
                    chalk.gray(` (${percentage}% reduction)`)
                );
            } else {
                spinner.succeed(`${imageRecord.image_name}: Scan completed`);
            }

            this.scanHistory.successful_scans++;
            return { success: true };

        } catch (error) {
            spinner.fail(`Failed: ${imageRecord.image_name} - ${error.message}`);
            this.scanHistory.failed_scans++;
            this.scanHistory.errors.push({
                image: imageRecord.image_name,
                error: error.message
            });
            return { success: false, error: error.message };
        }
    }

    /**
     * Main scanning orchestration
     */
    async scan() {
        console.log(chalk.bold.blue('\n🔍 Vulnerability Scanner Starting...\n'));
        console.log(chalk.gray(`Session ID: ${this.sessionId}`));
        console.log(chalk.gray(`Scan Mode: ${CONFIG.SCAN_MODE}`));
        console.log(chalk.gray(`Pull Before Scan: ${CONFIG.PULL_BEFORE_SCAN}`));

        try {
            // Check Trivy installation
            try {
                await execAsync('which trivy');
            } catch (error) {
                console.error(chalk.red('✗ Trivy is not installed!'));
                console.log(chalk.yellow('Install with: brew install trivy (Mac) or check https://aquasecurity.github.io/trivy'));
                process.exit(1);
            }

            // Update Trivy DB
            const updateSpinner = ora('Updating Trivy vulnerability database...').start();
            try {
                await execAsync('trivy image --download-db-only', { timeout: 60000 });
                updateSpinner.succeed('Trivy database updated');
            } catch (error) {
                updateSpinner.warn('Could not update Trivy DB, using existing');
            }

            // Fetch images to scan
            const images = await this.fetchImageRegistry();
            this.scanHistory.total_images_scanned = images.length;

            // Process images with concurrency limit
            console.log(chalk.bold(`\n📊 Scanning ${images.length} images...\n`));

            const results = await Promise.all(
                images.map(image =>
                    this.limit(() => this.processImage(image))
                )
            );

            // Update scan history
            this.scanHistory.completed_at = new Date().toISOString();
            const duration = Math.round(
                (new Date(this.scanHistory.completed_at) - new Date(this.scanHistory.started_at)) / 1000
            );
            this.scanHistory.scan_duration_seconds = duration;

            // Save scan history with session ID
            await supabase
                .from('scan_history')
                .insert({
                    ...this.scanHistory,
                    session_id: this.sessionId
                });

            // Print summary
            console.log(chalk.bold.blue('\n📈 Scan Complete!\n'));
            console.log(chalk.green(`✓ Successful: ${this.scanHistory.successful_scans}`));
            console.log(chalk.red(`✗ Failed: ${this.scanHistory.failed_scans}`));
            console.log(chalk.gray(`⏱ Duration: ${duration}s`));
            console.log(chalk.gray(`📝 Session: ${this.sessionId}`));

            if (this.scanHistory.failed_scans > 0) {
                console.log(chalk.yellow('\n⚠ Failed scans:'));
                this.scanHistory.errors.forEach(err => {
                    console.log(chalk.red(`  - ${err.image}: ${err.error}`));
                });
            }

            process.exit(this.scanHistory.failed_scans > 0 ? 1 : 0);

        } catch (error) {
            console.error(chalk.red('\n✗ Scanner failed:'), error);
            process.exit(1);
        }
    }
}

// Command line argument parsing
const args = process.argv.slice(2);
const command = args[0];

// Utility function for image validation
async function validateImageCommand(imagePath) {
    const scanner = new VulnerabilityScanner();
    const result = await scanner.validateImage(imagePath);

    if (result.valid) {
        console.log(chalk.green(`✓ Image is valid: ${imagePath}`));
        if (result.exists_locally) {
            console.log(chalk.gray('  Image exists locally'));
        } else if (result.needs_pull) {
            console.log(chalk.yellow('  Image needs to be pulled'));
        }
    } else {
        console.log(chalk.red(`✗ Image is invalid: ${imagePath}`));
        console.log(chalk.red(`  Error: ${result.error}`));
        if (result.needs_auth) {
            console.log(chalk.yellow('  Authentication may be required'));
        }
    }
}

// Handle commands
if (command === 'validate' && args[1]) {
    // Usage: node scanner.js validate <image-path>
    validateImageCommand(args[1]);
} else if (command === 'scan' || !command) {
    // Default scan operation
    const scanner = new VulnerabilityScanner();
    scanner.scan().catch(console.error);
} else {
    console.log(chalk.blue('Usage:'));
    console.log('  node scanner.js           # Run vulnerability scan');
    console.log('  node scanner.js validate <image>  # Validate image accessibility');
    console.log('\nEnvironment variables:');
    console.log('  SCAN_MODE=[upstream|ric|both]  # What to scan (default: both)');
    console.log('  PULL_BEFORE_SCAN=[true|false]  # Pull images before scanning (default: true)');
    console.log('  USE_FALLBACK=[true|false]      # Use fallback on RIC failures (default: false)');
}

export default VulnerabilityScanner;