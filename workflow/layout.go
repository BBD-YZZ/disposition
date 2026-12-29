package workflow

// AutoLayout 按拓扑层级给节点重排画布坐标（从左到右分层，同层纵向错开）。
// 用于 LLM 草稿缺少坐标或坐标重叠时兜底，保证打开画布即可读；不改变节点/连线语义。
func AutoLayout(g *Graph) {
	if g == nil || len(g.Nodes) == 0 {
		return
	}
	normalizeGraph(g)
	idx := buildGraphIndex(g)
	incoming := make(map[string][]string, len(idx.nodes))
	for id := range idx.nodes {
		incoming[id] = make([]string, 0, len(idx.incoming[id]))
		for _, e := range idx.incoming[id] {
			incoming[id] = append(incoming[id], e.Source)
		}
	}
	level := make(map[string]int, len(idx.nodes))
	visiting := make(map[string]bool, len(idx.nodes))
	var visit func(string) int
	visit = func(id string) int {
		if lv, ok := level[id]; ok {
			return lv
		}
		if visiting[id] {
			return 0
		}
		visiting[id] = true
		lv := 0
		for _, src := range incoming[id] {
			if cand := visit(src) + 1; cand > lv {
				lv = cand
			}
		}
		delete(visiting, id)
		level[id] = lv
		return lv
	}
	for id := range idx.nodes {
		visit(id)
	}
	rows := map[int][]string{}
	maxLevel := 0
	for id := range idx.nodes {
		lv := level[id]
		if lv > maxLevel {
			maxLevel = lv
		}
		rows[lv] = append(rows[lv], id)
	}
	maxCount := 0
	for _, row := range rows {
		sortNodeIDsByCanvas(row, idx.nodes)
		if len(row) > maxCount {
			maxCount = len(row)
		}
	}
	for lv := 0; lv <= maxLevel; lv++ {
		row := rows[lv]
		offset := float64(maxCount-len(row)) / 2 * 140
		for i, id := range row {
			node := idx.nodes[id]
			node.Position = Position{X: 80 + float64(lv)*260, Y: 120 + offset + float64(i)*140}
			for j := range g.Nodes {
				if g.Nodes[j].ID == id {
					g.Nodes[j].Position = node.Position
				}
			}
		}
	}
}
