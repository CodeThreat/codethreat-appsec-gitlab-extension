export class Logger {
  private groupStack: { name: string; id: string }[] = [];
  private verbose: boolean;
  private sectionCounter: number = 0;

  constructor(verbose: boolean = false) {
    this.verbose = verbose;
  }

  /**
   * Start a collapsible log group using GitLab CI section syntax
   */
  startGroup(name: string): void {
    const sectionId = `ct_section_${this.sectionCounter++}`;
    this.groupStack.push({ name, id: sectionId });
    const timestamp = Math.floor(Date.now() / 1000);
    process.stdout.write(
      `\x1b[0Ksection_start:${timestamp}:${sectionId}\r\x1b[0K${name}\n`
    );
  }

  /**
   * End the current log group
   */
  endGroup(): void {
    const section = this.groupStack.pop();
    if (section) {
      const timestamp = Math.floor(Date.now() / 1000);
      process.stdout.write(
        `\x1b[0Ksection_end:${timestamp}:${section.id}\r\x1b[0K\n`
      );
    }
  }

  /**
   * Log an informational message
   */
  info(message: string, metadata?: Record<string, unknown>): void {
    console.log(`ℹ️ ${message}`);
    if (metadata && this.isVerbose()) {
      console.log(`   Details: ${JSON.stringify(metadata, null, 2)}`);
    }
  }

  /**
   * Log a step in the process
   */
  step(title: string, message?: string): void {
    const logMessage = message ? `🔄 ${title}: ${message}` : `🔄 ${title}`;
    console.log(logMessage);
  }

  /**
   * Log a success message
   */
  success(title: string, message?: string): void {
    const logMessage = message ? `✅ ${title}: ${message}` : `✅ ${title}`;
    console.log(logMessage);
  }

  /**
   * Log a warning message
   */
  warning(message: string, metadata?: Record<string, unknown>): void {
    console.warn(`⚠️ ${message}`);
    if (metadata && this.isVerbose()) {
      console.log(`   Details: ${JSON.stringify(metadata, null, 2)}`);
    }
  }

  /**
   * Log an error message
   */
  error(message: string, metadata?: Record<string, unknown>): void {
    console.error(`❌ ${message}`);
    if (metadata) {
      console.error(`   Error Details: ${JSON.stringify(metadata, null, 2)}`);
    }
  }

  /**
   * Log a debug message (only in verbose mode)
   */
  debug(message: string, metadata?: Record<string, unknown>): void {
    if (this.isVerbose()) {
      console.log(`🔍 DEBUG: ${message}`);
      if (metadata) {
        console.log(`   Debug Details: ${JSON.stringify(metadata, null, 2)}`);
      }
    }
  }

  /**
   * Check if verbose logging is enabled
   */
  private isVerbose(): boolean {
    return this.verbose || process.env.CT_VERBOSE === 'true';
  }
}
