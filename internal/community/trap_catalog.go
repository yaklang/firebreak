package community

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const maxCustomTraps = 24

var customTrapID = regexp.MustCompile("^yak-[0-9a-f]{16}$")

type trapEdit struct {
	Action, ID, Name, Description, Source string
	Revision                              int
	Trial                                 trapTrial
	Confirm                               bool
}

// Keep templates separate from paths. An unmounted script may be reused on
// another path. Editing one that is live requires a copy or an explicit unmount.
func (d *managedDecoys) loadTemplates() error {
	if _, err := d.db.Exec(`CREATE TABLE IF NOT EXISTS trap_scripts(
        id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL, source TEXT NOT NULL, revision INTEGER NOT NULL)`); err != nil {
		return err
	}
	var all []trapScript
	done := false
	defer func() {
		if !done {
			closeTraps(all)
		}
	}()
	add := func(t trapScript, err error) error {
		if err != nil {
			return err
		}
		all = append(all, t)
		return all[len(all)-1].check(context.Background())
	}
	for _, builtin := range builtinTraps {
		if err := add(loadBuiltin(builtin)); err != nil {
			return fmt.Errorf("内置蜜罐 %s 加载失败 · %w", builtin.Name, err)
		}
	}
	rows, err := d.db.Query("SELECT id,name,description,source,revision FROM trap_scripts ORDER BY rowid")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var t trapScript
		if err = rows.Scan(&t.ID, &t.Name, &t.Description, &t.Source, &t.Revision); err != nil {
			return err
		}
		t.Suffix = t.ID
		if err = add(compileTrap(t)); err != nil {
			return fmt.Errorf("自定义蜜罐 %s 加载失败 · %w", t.Name, err)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	d.scripts.Store(&all)
	done = true
	return nil
}
func (d *managedDecoys) catalog(admin bool) []trapScript {
	out := slices.Clone(*d.scripts.Load())
	for i := range out {
		if !admin {
			out[i].Source = ""
		}
	}
	return out
}

func (s *server) editTrap(ctx context.Context, q trapEdit) (any, error) {
	switch q.Action {
	case "test":
		if err := q.Trial.validate(); err != nil {
			return nil, err
		}
		t, err := compileTrap(trapScript{ID: "preview", Name: "离线试跑", Source: q.Source})
		if err != nil {
			return nil, err
		}
		defer t.vm.Close()
		return q.Trial.run(ctx, t)
	case "save", "remove":
		if !q.Confirm {
			return nil, errors.New("请确认蜜罐变更")
		}
	default:
		return nil, errors.New("未知蜜罐操作")
	}
	t := trapScript{ID: q.ID, Name: strings.TrimSpace(q.Name), Description: strings.TrimSpace(q.Description), Source: strings.TrimSpace(q.Source), Revision: q.Revision + 1}
	if q.Action == "save" {
		if t.Name == "" || utf8.RuneCountInString(t.Name) > 28 || utf8.RuneCountInString(t.Description) > 120 || strings.ContainsAny(t.Name+t.Description, "\r\n\x00") {
			return nil, errors.New("请填写 1–28 字的名称和最多 120 字的描述")
		}
		if t.ID == "" {
			t.ID = "yak-" + secret()[:16]
		}
		t.Suffix = t.ID
		if !customTrapID.MatchString(t.ID) {
			return nil, errors.New("内置脚本只能复制，不能覆盖")
		}
		var err error
		t, err = compileTrap(t)
		if err != nil {
			return nil, err
		}
		defer func() {
			if t.vm != nil {
				_ = t.vm.Close()
			}
		}()
		if err = t.check(ctx); err != nil {
			return nil, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	all := slices.Clone(*s.decoys.scripts.Load())
	index := slices.IndexFunc(all, func(v trapScript) bool { return v.ID == q.ID })
	if q.ID != "" || q.Action == "remove" {
		if index < 0 || all[index].Builtin || q.Revision != all[index].Revision {
			return nil, errors.New("脚本已变更或为内置蜜罐，请刷新")
		}
		for _, m := range s.decoys.route.Load().mounts {
			if m.Kind == q.ID {
				return nil, errors.New("该蜜罐正在使用，请先卸载或另存副本")
			}
		}
	} else if q.Revision != 0 || len(all) >= len(builtinTraps)+maxCustomTraps {
		return nil, errors.New("请刷新，最多保留 24 个自定义蜜罐")
	}
	if q.Action == "save" && slices.ContainsFunc(all, func(v trapScript) bool { return v.ID != q.ID && strings.EqualFold(v.Name, t.Name) }) {
		return nil, errors.New("名称已存在，请换一个名称")
	}
	if q.Action == "remove" {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM trap_scripts WHERE id=?", q.ID); err != nil {
			return nil, err
		}
		defer all[index].vm.Close()
		all = slices.Delete(all, index, index+1)
	} else {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO trap_scripts(id,name,description,source,revision) VALUES(?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,source=excluded.source,revision=excluded.revision`,
			t.ID, t.Name, t.Description, t.Source, t.Revision); err != nil {
			return nil, err
		}
		if index < 0 {
			all = append(all, t)
		} else {
			defer all[index].vm.Close()
			all[index] = t
		}
		t.vm = nil // ownership transferred to the immutable snapshot
	}
	s.decoys.scripts.Store(&all)
	return map[string]string{"id": t.ID}, nil
}
