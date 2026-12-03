#!/usr/bin/env node
// Compatibility entry point for consumers of the original toolkit.
import { main } from './cli.mjs';
process.exitCode = await main();
