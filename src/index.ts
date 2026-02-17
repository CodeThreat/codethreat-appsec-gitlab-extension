/**
 * CodeThreat Security Scan for GitLab CI/CD
 * Uses CLI as a dependency instead of external installation
 */

import { TaskInputs } from './lib/task-inputs';
import { Logger } from './lib/logger';
import { CodeThreatTask } from './lib/codethreat-task';

async function run(): Promise<void> {
  try {
    // Initialize logger
    const verbose = process.env.CT_VERBOSE === 'true';
    const logger = new Logger(verbose);

    logger.info('Starting CodeThreat Security Scan');
    logger.info(`Project: ${process.env.CI_PROJECT_NAME || 'Unknown'}`);
    logger.info(`Pipeline: ${process.env.CI_PIPELINE_ID || 'Unknown'}`);
    logger.info(`Branch: ${process.env.CI_COMMIT_REF_NAME || 'Unknown'}`);

    // Parse task inputs from environment variables
    const inputs = TaskInputs.fromEnvironment();

    // Initialize and execute task
    const task = new CodeThreatTask(inputs, logger);
    const results = await task.execute();

    logger.success('CodeThreat Security Scan completed successfully');
    logger.info(`Scan ID: ${results.scanId}`);
    logger.info(`Violations found: ${results.violationCount}`);

    if (results.scanUrl) {
      logger.info(`View results: ${results.scanUrl}`);
    }

    process.exit(0);
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error occurred';
    console.error(`\n❌ CodeThreat Scan Failed: ${errorMessage}\n`);
    process.exit(1);
  }
}

run();
