package admission

func clonePlans(items []Plan) []Plan {
	copy := append([]Plan{}, items...)
	for i := range copy {
		copy[i].Files = nil

		copy[i].Checks = append([]Check{}, copy[i].Checks...)
		copy[i].Entries = append([]Entry{}, copy[i].Entries...)
		copy[i].SiteIDs = append([]string{}, copy[i].SiteIDs...)
	}
	return copy
}

func (m *Manager) storePlans(items []Plan) { view := clonePlans(items); m.readView.Store(&view) }
func (m *Manager) publishPlans() {
	m.storePlans(m.list())

}
