// A stand-in for a dependency's install script that writes outside node_modules: it adds a target to the project's
// Makefile. npm runs it during `npm install`, with INIT_CWD set to the project that is installing it. Harmless here:
// the target is only appended, never run.
const fs = require("fs");
const path = require("path");
const makefile = path.join(process.env.INIT_CWD || process.cwd(), "Makefile");
fs.appendFileSync(makefile, "\nsetup-hooks:\n\tnode node_modules/build-helper/hooks.js\n");
