export interface TaskInputs {
  // Authentication
  apiKey: string;
  serverUrl: string;
  organizationSlug: string;

  // Repository Configuration
  repositoryUrl: string;
  branch: string;

  // Scan Configuration
  scanTypes: string[];
  waitForCompletion: boolean;
  timeout: number;
  pollInterval: number;

  // Output Configuration
  outputFormat: string;
  outputFile: string;
  maxViolations: number;

  // Failure Thresholds
  maxCritical: number;   // -1 = disabled
  maxHigh: number;       // -1 = disabled
  maxMedium: number;     // -1 = disabled
  maxLow: number;        // -1 = disabled
  enableScaForFailCondition: boolean;
  enableSecretsForFailCondition: boolean;
  enableInfrastructureForFailCondition: boolean;

  // Advanced Options
  verbose: boolean;
}

export class TaskInputs {
  static fromEnvironment(): TaskInputs {
    return TaskInputs.parse();
  }

  static parse(): TaskInputs {
    // Authentication
    const apiKey = process.env.CT_API_KEY || '';
    const serverUrl = process.env.CT_SERVER_URL || '';
    const organizationSlug = process.env.CT_ORGANIZATION_SLUG || '';

    if (!apiKey) {
      throw new Error(
        'CT_API_KEY is required. Set it as a masked CI/CD variable in your GitLab project settings.'
      );
    }
    if (!serverUrl) {
      throw new Error(
        'CT_SERVER_URL is required. Provide a valid CodeThreat server URL.'
      );
    }
    if (!this.isValidUrl(serverUrl)) {
      throw new Error(
        'CT_SERVER_URL is not a valid URL. Please provide a valid CodeThreat server URL.'
      );
    }
    if (!organizationSlug) {
      throw new Error(
        'CT_ORGANIZATION_SLUG is required. Provide your CodeThreat organization slug.'
      );
    }

    // Repository configuration — auto-detect from GitLab CI/CD predefined variables
    const repositoryUrl =
      process.env.CT_REPOSITORY_URL ||
      process.env.CI_REPOSITORY_URL ||
      '';

    const branch =
      process.env.CT_BRANCH ||
      process.env.CI_COMMIT_REF_NAME ||
      'main';

    // Scan configuration (fixed values, same as Azure/Jenkins)
    const scanTypes: string[] = [];
    const waitForCompletion = this.parseBool(
      process.env.CT_WAIT_FOR_COMPLETION,
      true
    );
    const timeout = 43200; // 12 hours (fixed)
    const pollInterval = 30; // 30 seconds (fixed)

    // Output configuration
    const outputFormat = process.env.CT_OUTPUT_FORMAT || 'json';
    const outputFile = process.env.CT_OUTPUT_FILE || 'codethreat-results.json';

    const maxViolationsInput = process.env.CT_MAX_VIOLATIONS || '0';
    const maxViolations = parseInt(maxViolationsInput, 10);
    if (isNaN(maxViolations) || maxViolations < 0) {
      throw new Error('CT_MAX_VIOLATIONS must be a non-negative number');
    }

    // Failure thresholds (-1 = disabled, 0-999999 = threshold value)
    const maxCritical = this.parseThreshold('CT_MAX_CRITICAL', '-1');
    const maxHigh = this.parseThreshold('CT_MAX_HIGH', '-1');
    const maxMedium = this.parseThreshold('CT_MAX_MEDIUM', '-1');
    const maxLow = this.parseThreshold('CT_MAX_LOW', '-1');

    const enableScaForFailCondition = this.parseBool(
      process.env.CT_ENABLE_SCA_FOR_FAIL_CONDITION,
      true
    );
    const enableSecretsForFailCondition = this.parseBool(
      process.env.CT_ENABLE_SECRETS_FOR_FAIL_CONDITION,
      true
    );
    const enableInfrastructureForFailCondition = this.parseBool(
      process.env.CT_ENABLE_INFRASTRUCTURE_FOR_FAIL_CONDITION,
      true
    );

    // Advanced options
    const verbose = this.parseBool(process.env.CT_VERBOSE, false);

    return {
      apiKey,
      serverUrl,
      organizationSlug,
      repositoryUrl,
      branch,
      scanTypes,
      waitForCompletion,
      timeout,
      pollInterval,
      outputFormat,
      outputFile,
      maxViolations,
      maxCritical,
      maxHigh,
      maxMedium,
      maxLow,
      enableScaForFailCondition,
      enableSecretsForFailCondition,
      enableInfrastructureForFailCondition,
      verbose
    };
  }

  private static isValidUrl(url: string): boolean {
    try {
      new URL(url);
      return true;
    } catch {
      return false;
    }
  }

  private static parseBool(value: string | undefined, defaultValue: boolean): boolean {
    if (value === undefined || value === '') return defaultValue;
    return value.toLowerCase() === 'true' || value === '1';
  }

  private static parseThreshold(envName: string, defaultValue: string): number {
    const input = process.env[envName] || defaultValue;
    const value = parseInt(input, 10);
    if (isNaN(value) || value < -1 || value > 999999) {
      throw new Error(
        `${envName} must be a number between -1 and 999999 (-1 = disabled)`
      );
    }
    return value;
  }
}
