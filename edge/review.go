package edge

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/contracts"
)

type Review struct {
	EventID  string `json:"eventId"`
	Label    string `json:"label"`
	Coverage string `json:"coverage"`
	Training bool   `json:"training"`
}

// Review persists a local preview only. It has no network path.
func (a *App) Review(r Review) (contracts.Feedback, error) {
	f := contracts.Feedback{ID: uuid.NewString(), Label: r.Label, Training: r.Training, Engine: DependencyVersion("github.com/yaklang/secvec")}
	switch r.Label {
	case "false_positive":
		var raw []byte
		if err := a.store.db.QueryRow("SELECT data FROM events WHERE id=?", r.EventID).Scan(&raw); err != nil {
			return f, errors.New("找不到本机命中记录")
		}
		var e contracts.Event
		if json.Unmarshal(raw, &e) != nil || e.Kind != "detection" {
			return f, errors.New("只能从检测命中标注误报")
		}
		f.Rule = e.Result.Evidence.Rule
		f.Revision = e.Result.Evidence.Revision
		f.Coverage = e.Result.Evidence.Coverage
		if e.Result.Semantic != nil {
			f.Tier = e.Result.Semantic.Tier
		}
	case "false_negative":
		if r.EventID != "" {
			return f, errors.New("漏报请直接选择检测覆盖情况")
		}
		switch r.Coverage {
		case "unknown", "not_captured", "skipped", "truncated", "no_match", "observe", "unreported":
			f.Coverage = r.Coverage
		default:
			return f, errors.New("请选择检测覆盖情况")
		}
	default:
		return f, errors.New("未知标注类型")
	}
	b, err := json.Marshal(f)
	if err != nil {
		return f, err
	}
	_, err = a.store.db.Exec(`INSERT INTO reviews VALUES(?,?,?,?);
      DELETE FROM reviews WHERE rowid <= (SELECT MAX(rowid) FROM reviews)-1000 OR created<?`, f.ID, r.EventID, time.Now().Unix(), string(b), time.Now().Add(-30*24*time.Hour).Unix())
	return f, err
}
