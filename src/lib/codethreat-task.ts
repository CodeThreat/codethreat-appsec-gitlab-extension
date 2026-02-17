import * as fs from 'fs';
import * as path from 'path';
import { TaskInputs } from './task-inputs';
import { Logger } from './logger';
import { CodeThreatApiClient } from './api-client';

export interface TaskOutputs {
  scanId: string;
  repositoryId: string;
  violationCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  securityScore?: number;
  scanDuration?: number;
  scanUrl?: string;
  resultsFile: string;
}

export class CodeThreatTask {
  private inputs: TaskInputs;
  private logger: Logger;
  private apiClient: CodeThreatApiClient;

  constructor(inputs: TaskInputs, logger: Logger) {
    this.inputs = inputs;
    this.logger = logger;
    this.apiClient = new CodeThreatApiClient(
      {
        apiKey: inputs.apiKey,
        serverUrl: inputs.serverUrl,
        organizationSlug: inputs.organizationSlug,
        verbose: inputs.verbose
      },
      logger
    );
  }

  /**
   * Execute the complete CodeThreat security scan workflow
   */
  async execute(): Promise<TaskOutputs> {
    try {
      // Step 1: Validate authentication
      this.logger.startGroup('Authentication');
      await this.apiClient.validateAuth();
      this.logger.success('Authentication', 'Valid');
      this.logger.endGroup();

      // Step 2: Find existing repository (no auto-import)
      this.logger.startGroup('Repository Setup');
      const repository = await this.apiClient.findRepository(this.inputs.repositoryUrl);
      this.logger.success('Repository Setup', `Repository ID: ${repository.id}`);
      this.logger.endGroup();

      // Step 3: Execute security scan
      this.logger.startGroup('Security Scan');
      const scanResult = await this.apiClient.runScan(repository.id, {
        branch: this.inputs.branch,
        wait: this.inputs.waitForCompletion
      });
      this.logger.success('Security Scan', `Scan ID: ${scanResult.id}`);
      this.logger.endGroup();

      // Step 4: Export and process results (if scan completed)
      let resultsFile = '';
      if (scanResult.status === 'completed') {
        this.logger.startGroup('Results Processing');
        resultsFile = await this.apiClient.exportResults(scanResult.id, {
          format: this.inputs.outputFormat,
          outputFile: this.inputs.outputFile
        });
        this.logger.success('Results Processing', `${scanResult.violationCount} violations found`);
        this.logger.endGroup();
      } else {
        this.logger.info('Scan is running asynchronously - results will be available later');
        resultsFile = 'scan-pending';
      }

      // Step 5: Write GitLab outputs (dotenv artifact for downstream jobs)
      this.writeGitLabOutputs(scanResult);

      // Step 6: Check failure conditions
      this.checkFailureConditions(scanResult);

      return {
        scanId: scanResult.id,
        repositoryId: repository.id,
        violationCount: scanResult.violationCount,
        criticalCount: scanResult.criticalCount,
        highCount: scanResult.highCount,
        mediumCount: scanResult.mediumCount,
        lowCount: scanResult.lowCount,
        securityScore: scanResult.securityScore,
        scanDuration: scanResult.scanDuration,
        scanUrl: scanResult.scanUrl,
        resultsFile
      };
    } catch (error) {
      this.logger.error('Task execution failed', {
        error: error instanceof Error ? error.message : 'Unknown error'
      });
      throw error;
    }
  }

  /**
   * Write a dotenv artifact file so downstream GitLab jobs can access scan results
   */
  private writeGitLabOutputs(scanResult: any): void {
    this.logger.info('Writing GitLab CI/CD output variables');

    const envLines: string[] = [
      `CT_SCAN_ID=${scanResult.id}`,
      `CT_VIOLATION_COUNT=${scanResult.violationCount}`,
      `CT_CRITICAL_COUNT=${scanResult.criticalCount}`,
      `CT_HIGH_COUNT=${scanResult.highCount}`,
      `CT_MEDIUM_COUNT=${scanResult.mediumCount}`,
      `CT_LOW_COUNT=${scanResult.lowCount}`,
      `CT_STATUS=${scanResult.status || 'completed'}`,
      `CT_REPOSITORY=${this.extractRepoName(this.inputs.repositoryUrl)}`,
      `CT_BRANCH=${this.inputs.branch || 'main'}`,
      `CT_RESULTS_FILE=${this.inputs.outputFile || 'codethreat-results.json'}`
    ];

    if (scanResult.securityScore !== undefined) {
      envLines.push(`CT_SECURITY_SCORE=${scanResult.securityScore}`);
    }

    if (scanResult.scanDuration !== undefined) {
      envLines.push(`CT_SCAN_DURATION=${scanResult.scanDuration}`);
    }

    if (scanResult.scanUrl) {
      envLines.push(`CT_SCAN_URL=${scanResult.scanUrl}`);
    }

    const envFilePath = path.resolve('codethreat.env');
    fs.writeFileSync(envFilePath, envLines.join('\n') + '\n');

    this.logger.info(`Output variables written to: ${envFilePath}`);
    this.logger.debug('GitLab output variables', {
      scanId: scanResult.id,
      violationCount: scanResult.violationCount,
      securityScore: scanResult.securityScore
    });
  }

  /**
   * Extract repository name from URL for display
   */
  private extractRepoName(url: string): string {
    if (!url) return 'Unknown Repository';

    const gitMatch = url.match(/\/([^/]+?)(?:\.git)?$/);
    if (gitMatch) {
      return gitMatch[1];
    }

    return 'Unknown Repository';
  }

  /**
   * Check if build should fail based on violation counts and thresholds
   */
  private checkFailureConditions(scanResult: any): void {
    let { criticalCount, highCount, mediumCount, lowCount, violationCount } = scanResult;

    const excludedTypes: string[] = [];
    let excludedTotal = 0;

    // If SCA should be excluded from fail conditions
    if (!this.inputs.enableScaForFailCondition) {
      const scaCritical = scanResult.scaCriticalCount || 0;
      const scaHigh = scanResult.scaHighCount || 0;
      const scaMedium = scanResult.scaMediumCount || 0;
      const scaLow = scanResult.scaLowCount || 0;
      const scaTotal = scaCritical + scaHigh + scaMedium + scaLow;

      criticalCount = Math.max(0, criticalCount - scaCritical);
      highCount = Math.max(0, highCount - scaHigh);
      mediumCount = Math.max(0, mediumCount - scaMedium);
      lowCount = Math.max(0, lowCount - scaLow);
      violationCount = Math.max(0, violationCount - scaTotal);

      if (scaTotal > 0) {
        excludedTypes.push(`SCA (${scaTotal})`);
        excludedTotal += scaTotal;
      }
    }

    // If Secrets should be excluded from fail conditions
    if (!this.inputs.enableSecretsForFailCondition) {
      const secretsCritical = scanResult.secretsCriticalCount || 0;
      const secretsHigh = scanResult.secretsHighCount || 0;
      const secretsMedium = scanResult.secretsMediumCount || 0;
      const secretsLow = scanResult.secretsLowCount || 0;
      const secretsTotal = secretsCritical + secretsHigh + secretsMedium + secretsLow;

      criticalCount = Math.max(0, criticalCount - secretsCritical);
      highCount = Math.max(0, highCount - secretsHigh);
      mediumCount = Math.max(0, mediumCount - secretsMedium);
      lowCount = Math.max(0, lowCount - secretsLow);
      violationCount = Math.max(0, violationCount - secretsTotal);

      if (secretsTotal > 0) {
        excludedTypes.push(`Secrets (${secretsTotal})`);
        excludedTotal += secretsTotal;
      }
    }

    // If Infrastructure (IaC) should be excluded from fail conditions
    if (!this.inputs.enableInfrastructureForFailCondition) {
      const iacCritical = scanResult.iacCriticalCount || 0;
      const iacHigh = scanResult.iacHighCount || 0;
      const iacMedium = scanResult.iacMediumCount || 0;
      const iacLow = scanResult.iacLowCount || 0;
      const iacTotal = iacCritical + iacHigh + iacMedium + iacLow;

      criticalCount = Math.max(0, criticalCount - iacCritical);
      highCount = Math.max(0, highCount - iacHigh);
      mediumCount = Math.max(0, mediumCount - iacMedium);
      lowCount = Math.max(0, lowCount - iacLow);
      violationCount = Math.max(0, violationCount - iacTotal);

      if (iacTotal > 0) {
        excludedTypes.push(`Infrastructure (${iacTotal})`);
        excludedTotal += iacTotal;
      }
    }

    if (excludedTypes.length > 0) {
      this.logger.info(
        `Violations excluded from threshold checks: ${excludedTypes.join(', ')} (${excludedTotal} total excluded)`
      );
    }

    // Critical threshold check
    if (this.inputs.maxCritical >= 0 && criticalCount >= this.inputs.maxCritical) {
      const excludedInfo = excludedTypes.length > 0 ? ` (${excludedTypes.join(', ')} excluded)` : '';
      throw new Error(
        `Build failed: ${criticalCount} critical vulnerabilities found (threshold: ${this.inputs.maxCritical})${excludedInfo}`
      );
    }

    // High threshold check
    if (this.inputs.maxHigh >= 0 && highCount >= this.inputs.maxHigh) {
      const excludedInfo = excludedTypes.length > 0 ? ` (${excludedTypes.join(', ')} excluded)` : '';
      throw new Error(
        `Build failed: ${highCount} high severity vulnerabilities found (threshold: ${this.inputs.maxHigh})${excludedInfo}`
      );
    }

    // Medium threshold check
    if (this.inputs.maxMedium >= 0 && mediumCount >= this.inputs.maxMedium) {
      const excludedInfo = excludedTypes.length > 0 ? ` (${excludedTypes.join(', ')} excluded)` : '';
      throw new Error(
        `Build failed: ${mediumCount} medium severity vulnerabilities found (threshold: ${this.inputs.maxMedium})${excludedInfo}`
      );
    }

    // Low threshold check
    if (this.inputs.maxLow >= 0 && lowCount >= this.inputs.maxLow) {
      const excludedInfo = excludedTypes.length > 0 ? ` (${excludedTypes.join(', ')} excluded)` : '';
      throw new Error(
        `Build failed: ${lowCount} low severity vulnerabilities found (threshold: ${this.inputs.maxLow})${excludedInfo}`
      );
    }

    // Total violations check
    if (this.inputs.maxViolations > 0 && violationCount > this.inputs.maxViolations) {
      const excludedInfo = excludedTypes.length > 0 ? ` (${excludedTypes.join(', ')} excluded)` : '';
      throw new Error(
        `Build failed: ${violationCount} violations exceed maximum allowed (${this.inputs.maxViolations})${excludedInfo}`
      );
    }

    // Log success conditions
    const excludedInfo = excludedTypes.length > 0 ? ` (${excludedTypes.join(', ')} excluded)` : '';

    if (this.inputs.maxCritical >= 0) {
      this.logger.info(`Critical threshold check passed (${criticalCount}/${this.inputs.maxCritical})${excludedInfo}`);
    } else if (criticalCount === 0) {
      this.logger.info('No critical vulnerabilities found');
    }

    if (this.inputs.maxHigh >= 0) {
      this.logger.info(`High threshold check passed (${highCount}/${this.inputs.maxHigh})${excludedInfo}`);
    } else if (highCount === 0) {
      this.logger.info('No high severity vulnerabilities found');
    }

    if (this.inputs.maxMedium >= 0) {
      this.logger.info(`Medium threshold check passed (${mediumCount}/${this.inputs.maxMedium})${excludedInfo}`);
    }

    if (this.inputs.maxLow >= 0) {
      this.logger.info(`Low threshold check passed (${lowCount}/${this.inputs.maxLow})${excludedInfo}`);
    }

    if (this.inputs.maxViolations > 0) {
      this.logger.info(`Violation count check passed (${violationCount}/${this.inputs.maxViolations})${excludedInfo}`);
    }
  }
}
