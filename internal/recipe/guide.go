package recipe

// Example is a small recipe that passes Compile. AI models get it with every rejected draft, so they stop guessing
// the cell field names. The pi extension carries a copy in the recipe_draft description (a test keeps them equal).
const Example = `apiVersion: pi-stone/v1
kind: Recipe
metadata: { name: powershell.version }
spec:
  kind: check
  risk: read
  idempotent: true
  cells:
    - id: prompt
      type: markdown
      source: Show the PowerShell version of the host.
    - { id: show-version, type: code, runtime: powershell, os: [linux, darwin, windows], phase: apply, source: "$PSVersionTable.PSVersion.ToString()" }
`

// Guide explains the format in the words of the lint messages. Cells have exactly these fields: id, type, runtime, os,
// phase, source.
const Guide = "Recipe format. metadata has only name (letters, digits, dot, dash). spec has kind, risk (read, write, restart or reboot), " +
	"idempotent, params and cells. A cell has only id, type, runtime, os, phase and source: the first cell is type markdown (id and source), " +
	"the others are type code with runtime (bash, powershell, python or typescript), os (list of linux, darwin, windows), phase (check, apply, verify or rollback) " +
	"and the script text in source. The recipe needs at least one cell with phase apply; risk other than read needs a rollback cell. Working example:\n" + Example
