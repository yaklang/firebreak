package admission

import "fmt"

// Original/Candidate snapshots stay immutable. A later, explicitly dependent
// shadow plan supplies the expected complete file, including earlier sites.
// This also works after a crash between configuration and metadata writes.
func (m *Manager) activeUnchanged(r *record) error {
	for path, content := range r.Candidate {
		latest := r
		for _, peer := range m.plans {
			if peer.Plan.State != "active" && peer.Plan.State != "recovery_required" {
				continue
			}
			if _, changes := peer.Candidate[path]; !changes {
				continue
			}
			for _, id := range peer.DependsOn {
				if id == r.Plan.ID && peer.Plan.CreatedAt.After(latest.Plan.CreatedAt) {
					latest = peer
				}
			}
		}
		if latest != r {
			content = latest.Candidate[path]
		}
		current, err := readConfig(path)
		if err != nil {
			return err
		}
		if current.Content != content {
			return fmt.Errorf("配置已被其他操作修改：%s。请重新检测，不会覆盖现有更改", path)
		}
	}
	return nil
}
