import { Logger } from './logger';
import { CodeThreatApiClient as CLIApiClient } from '@codethreat/appsec-cli';
import * as fs from 'fs';
import * as path from 'path';

interface CodeThreatAPIConfig {
  apiKey: string;
  serverUrl: string;
  organizationSlug: string;
  verbose?: boolean;
}

interface Repository {
  id: string;
  name: string;
  url: string;
  provider: string;
  organizationSlug?: string;
}

interface ScanResult {
  id: string;
  repositoryId: string;
  branch: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  violationCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  securityScore?: number;
  scanDuration?: number;
  scanUrl?: string;
  completedAt?: Date;
  typeBreakdown?: Record<string, number>;
  scaCriticalCount?: number;
  scaHighCount?: number;
  scaMediumCount?: number;
  scaLowCount?: number;
  secretsCriticalCount?: number;
  secretsHighCount?: number;
  secretsMediumCount?: number;
  secretsLowCount?: number;
  iacCriticalCount?: number;
  iacHighCount?: number;
  iacMediumCount?: number;
  iacLowCount?: number;
}

interface ScanOptions {
  branch: string;
  wait: boolean;
}

interface ExportOptions {
  format: string;
  outputFile: string;
}

/**
 * CodeThreat API Client for GitLab CI/CD
 * Uses the CLI package as a dependency instead of external installation
 */
export class CodeThreatApiClient {
  private config: CodeThreatAPIConfig;
  private logger: Logger;
  private cliClient: CLIApiClient;

  constructor(config: CodeThreatAPIConfig, logger: Logger) {
    this.config = config;
    this.logger = logger;

    // Set environment variables for CLI API client
    process.env.CT_API_KEY = config.apiKey;
    process.env.CT_SERVER_URL = config.serverUrl;
    process.env.CT_VERBOSE = config.verbose?.toString() || 'false';

    if (config.organizationSlug) {
      process.env.CT_ORG_SLUG = config.organizationSlug;
    }

    // Initialize CLI API client
    this.cliClient = new CLIApiClient();
  }

  /**
   * Validate API authentication
   */
  async validateAuth(): Promise<void> {
    try {
      this.logger.step('Validating API credentials');

      await this.cliClient.validateAuth({
        includePermissions: true,
        includeOrganizations: true
      });

      this.logger.info('Authentication validated successfully');
    } catch (error) {
      throw new Error(
        `Authentication failed: ${error instanceof Error ? error.message : 'Unknown error'}`
      );
    }
  }

  /**
   * Find existing repository with flexible URL matching
   */
  async findRepository(repositoryUrl: string): Promise<Repository> {
    try {
      this.logger.step('Repository Setup', `Finding existing repository: ${repositoryUrl}`);

      try {
        const result = await this.cliClient.importRepository({
          url: repositoryUrl,
          organizationSlug: this.config.organizationSlug,
          name: this.extractRepoName(repositoryUrl),
          provider: 'gitlab',
          autoScan: false,
          scanTypes: [],
          isPrivate: false
        });

        if (result.alreadyExists) {
          this.logger.info(`Repository found with URL: ${repositoryUrl}`);

          const repository: Repository = {
            id: result.repository.id,
            name: result.repository.name,
            url: result.repository.url,
            provider: result.repository.provider,
            organizationSlug: this.config.organizationSlug
          };

          return repository;
        } else {
          this.logger.warning('Repository auto-created - this suggests it wasn\'t pre-imported');
          throw new Error('Repository not found in existing imports');
        }
      } catch (error) {
        const errorMessage = error instanceof Error ? error.message : 'Unknown error';

        throw new Error(
          `Repository not found: ${repositoryUrl}\n` +
          `Please import this repository through the CodeThreat web interface first.\n` +
          `Error: ${errorMessage}`
        );
      }
    } catch (error) {
      throw new Error(
        `Repository setup failed: ${error instanceof Error ? error.message : 'Unknown error'}`
      );
    }
  }

  /**
   * Execute security scan
   */
  async runScan(repositoryId: string, options: ScanOptions): Promise<ScanResult> {
    try {
      this.logger.step('Scan Execution', 'Starting security scan');

      const result = await this.cliClient.runScan({
        repositoryId,
        organizationSlug: this.config.organizationSlug,
        branch: options.branch,
        scanTypes: [],
        wait: options.wait,
        timeout: 43200,
        pollInterval: 30,
        scanTrigger: 'gitlab' as any
      });

      let scanResult: ScanResult = {
        id: result.scan.id,
        repositoryId,
        branch: options.branch,
        status: result.synchronous ? 'completed' : 'running',
        violationCount: result.results?.total || 0,
        criticalCount: result.results?.critical || 0,
        highCount: result.results?.high || 0,
        mediumCount: result.results?.medium || 0,
        lowCount: result.results?.low || 0,
        securityScore: result.scan.securityScore,
        scanDuration: result.duration,
        completedAt: result.synchronous ? new Date() : undefined
      };

      // Fetch detailed results to get type-level breakdown by severity
      if (result.synchronous) {
        try {
          const detailedResults = await this.cliClient.exportScanResults({
            scanId: result.scan.id,
            format: 'json',
            includeMetadata: true
          });

          if (detailedResults.results && typeof detailedResults.results === 'object') {
            const results = detailedResults.results as any;

            if (results.violations && Array.isArray(results.violations)) {
              const typeBreakdown: Record<string, number> = {};
              let criticalCount = 0, highCount = 0, mediumCount = 0, lowCount = 0;
              let scaCritical = 0, scaHigh = 0, scaMedium = 0, scaLow = 0;
              let secretsCritical = 0, secretsHigh = 0, secretsMedium = 0, secretsLow = 0;
              let iacCritical = 0, iacHigh = 0, iacMedium = 0, iacLow = 0;

              results.violations.forEach((violation: any) => {
                const type = violation.type || 'UNKNOWN';
                typeBreakdown[type] = (typeBreakdown[type] || 0) + 1;

                const severity = violation.severity?.toUpperCase() || '';

                switch (severity) {
                  case 'CRITICAL': criticalCount++; break;
                  case 'HIGH': highCount++; break;
                  case 'MEDIUM': mediumCount++; break;
                  case 'LOW': lowCount++; break;
                }

                if (type === 'SCA') {
                  switch (severity) {
                    case 'CRITICAL': scaCritical++; break;
                    case 'HIGH': scaHigh++; break;
                    case 'MEDIUM': scaMedium++; break;
                    case 'LOW': scaLow++; break;
                  }
                } else if (type === 'SECRET' || type === 'SECRETS') {
                  switch (severity) {
                    case 'CRITICAL': secretsCritical++; break;
                    case 'HIGH': secretsHigh++; break;
                    case 'MEDIUM': secretsMedium++; break;
                    case 'LOW': secretsLow++; break;
                  }
                } else if (type === 'IAC') {
                  switch (severity) {
                    case 'CRITICAL': iacCritical++; break;
                    case 'HIGH': iacHigh++; break;
                    case 'MEDIUM': iacMedium++; break;
                    case 'LOW': iacLow++; break;
                  }
                }
              });

              scanResult.violationCount = criticalCount + highCount + mediumCount + lowCount;
              scanResult.criticalCount = criticalCount;
              scanResult.highCount = highCount;
              scanResult.mediumCount = mediumCount;
              scanResult.lowCount = lowCount;

              scanResult.typeBreakdown = typeBreakdown;
              scanResult.scaCriticalCount = scaCritical;
              scanResult.scaHighCount = scaHigh;
              scanResult.scaMediumCount = scaMedium;
              scanResult.scaLowCount = scaLow;
              scanResult.secretsCriticalCount = secretsCritical;
              scanResult.secretsHighCount = secretsHigh;
              scanResult.secretsMediumCount = secretsMedium;
              scanResult.secretsLowCount = secretsLow;
              scanResult.iacCriticalCount = iacCritical;
              scanResult.iacHighCount = iacHigh;
              scanResult.iacMediumCount = iacMedium;
              scanResult.iacLowCount = iacLow;
            } else if (results.summary) {
              scanResult.violationCount = results.summary.total || 0;
              scanResult.criticalCount = results.summary.critical || 0;
              scanResult.highCount = results.summary.high || 0;
              scanResult.mediumCount = results.summary.medium || 0;
              scanResult.lowCount = results.summary.low || 0;
            }
          }
        } catch (error) {
          this.logger.warning(
            `Failed to get detailed results: ${error instanceof Error ? error.message : 'Unknown error'}`
          );
        }
      }

      scanResult.scanUrl = this.generateScanUrl(scanResult.id);

      this.logger.info('Scan execution completed');

      if (result.synchronous) {
        this.logger.info(`Scan completed in ${result.duration} seconds`);
        this.logger.info(
          `Violations found: ${scanResult.violationCount} (Critical: ${scanResult.criticalCount}, High: ${scanResult.highCount})`
        );

        if (scanResult.typeBreakdown && Object.keys(scanResult.typeBreakdown).length > 0) {
          this.logger.info('Violation Types:');
          Object.entries(scanResult.typeBreakdown).forEach(([type, count]) => {
            const friendlyName = this.getViolationTypeFriendlyName(type);
            this.logger.info(`   ${friendlyName}: ${count}`);
          });
        }
      } else {
        this.logger.info('Scan started asynchronously');
        this.logger.warning('Consider setting CT_WAIT_FOR_COMPLETION=true for CI/CD workflows');
      }

      return scanResult;
    } catch (error) {
      throw new Error(
        `Scan execution failed: ${error instanceof Error ? error.message : 'Unknown error'}`
      );
    }
  }

  /**
   * Export scan results
   */
  async exportResults(scanId: string, options: ExportOptions): Promise<string> {
    try {
      this.logger.step('Results Export', `Exporting in ${options.format} format`);

      const result = await this.cliClient.exportScanResults({
        scanId,
        format: options.format as any,
        includeMetadata: true
      });

      const outputPath = path.resolve(options.outputFile);

      let fileContent: string;
      if (typeof result.results === 'string') {
        fileContent = result.results;
      } else {
        fileContent = JSON.stringify(result.results, null, 2);
      }

      fs.writeFileSync(outputPath, fileContent);

      this.logger.info(`Results saved to: ${outputPath}`);
      return outputPath;
    } catch (error) {
      throw new Error(
        `Results export failed: ${error instanceof Error ? error.message : 'Unknown error'}`
      );
    }
  }

  /**
   * Extract repository name from URL
   */
  private extractRepoName(url: string): string {
    const match = url.match(/\/([^/]+?)(?:\.git)?$/);
    return match ? match[1] : 'unknown-repository';
  }

  /**
   * Generate URL to view scan results in CodeThreat dashboard
   */
  private generateScanUrl(scanId: string): string {
    const baseUrl = this.config.serverUrl.replace('/api', '').replace('api.', 'app.');

    if (this.config.organizationSlug) {
      return `${baseUrl}/${this.config.organizationSlug}/scans/${scanId}`;
    }

    return `${baseUrl}/scans/${scanId}`;
  }

  /**
   * Get friendly name for violation type
   */
  private getViolationTypeFriendlyName(type: string): string {
    switch (type.toUpperCase()) {
      case 'SCA':
        return 'Dependencies';
      case 'SAST':
      case 'AGENTIC_SAST':
        return 'Security Issues';
      case 'SECRET':
      case 'SECRETS':
        return 'Secrets';
      case 'IAC':
        return 'Infrastructure';
      case 'SBOM':
        return 'Software Bill of Materials';
      default:
        return type.substring(0, 1).toUpperCase() + type.substring(1).toLowerCase();
    }
  }
}
