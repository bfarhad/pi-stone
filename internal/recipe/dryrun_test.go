package recipe

import (
	"reflect"
	"testing"
)

func TestDryRunFindings(t *testing.T) {
	const wantMsg = "apply cell must read PARAMETER_DRY_RUN, or the recipe needs a check cell: a dry run without check cells runs the apply cells"

	tests := []struct {
		name string
		r    *Recipe
		want []Finding
	}{
		{
			name: "nil recipe",
			r:    nil,
			want: nil,
		},
		{
			name: "no cells",
			r:    &Recipe{Spec: Spec{Risk: "write"}},
			want: nil,
		},
		{
			name: "empty risk is non-read",
			r: &Recipe{Spec: Spec{
				Cells: []Cell{
					{ID: "apply", Type: "code", Phase: "apply", Source: "echo hi"},
				},
			}},
			want: []Finding{{Cell: "apply", Msg: wantMsg}},
		},
		{
			name: "read risk is safe",
			r: &Recipe{Spec: Spec{
				Risk: "read",
				Cells: []Cell{
					{ID: "apply", Type: "code", Phase: "apply", Source: "echo hi"},
				},
			}},
			want: nil,
		},
		{
			name: "code check cell is safe",
			r: &Recipe{Spec: Spec{
				Risk: "write",
				Cells: []Cell{
					{ID: "check", Type: "code", Phase: "check", Source: "test -f file"},
					{ID: "apply", Type: "code", Phase: "apply", Source: "echo hi"},
				},
			}},
			want: nil,
		},
		{
			name: "markdown check does not count as code check",
			r: &Recipe{Spec: Spec{
				Risk: "write",
				Cells: []Cell{
					{ID: "md-check", Type: "markdown", Phase: "check", Source: "check"},
					{ID: "apply", Type: "code", Phase: "apply", Source: "echo hi"},
				},
			}},
			want: []Finding{{Cell: "apply", Msg: wantMsg}},
		},
		{
			name: "markdown cells are ignored",
			r: &Recipe{Spec: Spec{
				Risk: "write",
				Cells: []Cell{
					{ID: "md-apply", Type: "markdown", Phase: "apply", Source: "echo hi"},
					{ID: "md-verify", Type: "markdown", Phase: "verify", Source: "verify"},
				},
			}},
			want: nil,
		},
		{
			name: "other code phases are ignored",
			r: &Recipe{Spec: Spec{
				Risk: "write",
				Cells: []Cell{
					{ID: "verify", Type: "code", Phase: "verify", Source: "echo hi"},
					{ID: "rollback", Type: "code", Phase: "rollback", Source: "echo hi"},
				},
			}},
			want: nil,
		},
		{
			name: "apply cell without DRY_RUN",
			r: &Recipe{Spec: Spec{
				Risk:  "write",
				Cells: []Cell{{ID: "apply", Type: "code", Phase: "apply", Source: "echo hi"}},
			}},
			want: []Finding{{Cell: "apply", Msg: wantMsg}},
		},
		{
			name: "apply cell with DRY_RUN",
			r: &Recipe{Spec: Spec{
				Risk:  "write",
				Cells: []Cell{{ID: "apply", Type: "code", Phase: "apply", Source: `if [ "$PARAMETER_DRY_RUN" = "True" ]; then exit 0; fi`}},
			}},
			want: nil,
		},
		{
			name: "multiple apply cells without DRY_RUN",
			r: &Recipe{Spec: Spec{
				Risk: "write",
				Cells: []Cell{
					{ID: "apply-1", Type: "code", Phase: "apply", Source: "echo one"},
					{ID: "apply-2", Type: "code", Phase: "apply", Source: "echo two"},
				},
			}},
			want: []Finding{
				{Cell: "apply-1", Msg: wantMsg},
				{Cell: "apply-2", Msg: wantMsg},
			},
		},
		{
			name: "mixed cells only report offending apply cell",
			r: &Recipe{Spec: Spec{
				Risk: "write",
				Cells: []Cell{
					{ID: "md-apply", Type: "markdown", Phase: "apply", Source: "echo hi"},
					{ID: "apply-ok", Type: "code", Phase: "apply", Source: "echo $PARAMETER_DRY_RUN"},
					{ID: "apply-bad", Type: "code", Phase: "apply", Source: "echo hi"},
					{ID: "verify", Type: "code", Phase: "verify", Source: "echo hi"},
				},
			}},
			want: []Finding{{Cell: "apply-bad", Msg: wantMsg}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dryRunFindings(tt.r)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("dryRunFindings() = %#v, want %#v", got, tt.want)
			}
		})
	}
}
