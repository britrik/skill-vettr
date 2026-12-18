const JS_SOURCES = `    pattern-sources:
      - pattern-either:
          - pattern: process.env
          - pattern: process.argv
          - pattern: $REQ.body
          - pattern: $REQ.query
          - patterns:
              - pattern-either:
                  - pattern: fs.readFileSync($FILE, ...)
                  - pattern: fs.readFile($FILE, ...)
                  - pattern: fs.promises.readFile($FILE, ...)
                  - patterns:
                      - pattern-either:
                          - pattern-inside: |
                              import { readFileSync } from "node:fs";
                              ...
                          - pattern-inside: |
                              import { readFile } from "node:fs/promises";
                              ...
                      - pattern-either:
                          - pattern: readFileSync($FILE, ...)
                          - pattern: readFile($FILE, ...)
              - metavariable-regex:
                  metavariable: $FILE
                  regex: '(?i)^["'']?([^"'']*/)?skill[.]md["'']?$'
`;

export const SEMGREP_RULES = `
rules:
  - id: vettr-js-execution
    languages: [javascript, typescript]
    severity: WARNING
    message: Skill input flows to command or dynamic code execution.
    mode: taint
${JS_SOURCES.trimEnd()}
    pattern-sinks:
      - patterns:
          - pattern-either:
              - pattern: child_process.exec($SINK, ...)
              - pattern: child_process.execSync($SINK, ...)
              - pattern: child_process.spawn($SINK, ...)
              - pattern: child_process.spawnSync($SINK, ...)
              - pattern: eval($SINK)
              - pattern: new Function(..., $SINK)
          - focus-metavariable: $SINK
  - id: vettr-js-network
    languages: [javascript, typescript]
    severity: WARNING
    message: Skill input flows to a network request.
    mode: taint
${JS_SOURCES.trimEnd()}
    pattern-sinks:
      - pattern-either:
          - pattern: fetch(...)
          - pattern: axios.$METHOD(...)
          - pattern: http.request(...)
          - pattern: https.request(...)
          - pattern: net.connect(...)
  - id: vettr-js-state
    languages: [javascript, typescript]
    severity: WARNING
    message: Skill input controls a filesystem path or environment write.
    mode: taint
${JS_SOURCES.trimEnd()}
    pattern-sinks:
      - patterns:
          - pattern-either:
              - pattern: fs.readFile($SINK, ...)
              - pattern: fs.readFileSync($SINK, ...)
              - pattern: fs.writeFile($SINK, ...)
              - pattern: fs.writeFileSync($SINK, ...)
              - pattern: fs.promises.readFile($SINK, ...)
              - pattern: fs.promises.writeFile($SINK, ...)
              - pattern: process.env[...] = $SINK
              - pattern: process.env.$KEY = $SINK
          - focus-metavariable: $SINK
  - id: vettr-python-input
    languages: [python]
    severity: WARNING
    message: Skill input flows to Python execution, network, file or environment operations.
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: os.environ
          - pattern: os.getenv(...)
          - pattern: sys.argv
          - pattern: input(...)
          - pattern: open("SKILL.md", ...).read(...)
          - pattern: pathlib.Path("SKILL.md").read_text(...)
    pattern-sinks:
      - pattern-either:
          - pattern: os.system(...)
          - pattern: subprocess.run(...)
          - pattern: subprocess.Popen(...)
          - pattern: eval(...)
          - pattern: exec(...)
          - pattern: requests.$METHOD(...)
          - pattern: urllib.request.urlopen(...)
          - pattern: open(...)
          - pattern: os.environ[...] = ...
  - id: vettr-shell-input
    languages: [bash]
    severity: WARNING
    message: Shell argument or skill manifest contents flow to execution or a network command.
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: $1
          - pattern: $@
          - pattern: $(cat SKILL.md)
    pattern-sinks:
      - pattern-either:
          - pattern: eval ...
          - pattern: bash -c ...
          - pattern: sh -c ...
          - pattern: curl ...
          - pattern: wget ...
`;
