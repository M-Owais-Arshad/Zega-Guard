from collections import deque
from heapq import heappop, heappush
from html import escape
from time import perf_counter


class SearchProblem:
    """Directed analyst-supplied graph for defensive reachability and isolation analysis."""

    def __init__(self, hosts, links, excluded_host=None, excluded_link=None):
        self.hosts = {row["name"]: row for row in hosts if not row["is_isolated"] and row["name"] != excluded_host}
        self.edges = {name: {} for name in self.hosts}
        self.reverse = {name: [] for name in self.hosts}
        for row in links:
            source, target = row["source_host"], row["target_host"]
            if source not in self.edges or target not in self.edges or row["is_blocked"] or row["id"] == excluded_link:
                continue
            cost = max(1, round(11 - self.hosts[target]["cvss_score"])) + row["friction"]
            if cost < 1:
                raise ValueError("Topology edge costs must be positive")
            self.edges[source][target] = min(cost, self.edges[source].get(target, cost))
            if source not in self.reverse[target]:
                self.reverse[target].append(source)
        self.minimum_cost = min((cost for edges in self.edges.values() for cost in edges.values()), default=1)

    def distances(self, start, reverse=False):
        if start not in self.edges:
            raise ValueError("Choose an active host")
        edges = self.reverse if reverse else self.edges
        distances = {start: 0}
        queue = deque([start])
        while queue:
            name = queue.popleft()
            for neighbor in edges[name]:
                if neighbor not in distances:
                    distances[neighbor] = distances[name] + 1
                    queue.append(neighbor)
        return distances

    def search(self, start, goal, algorithm):
        if start not in self.edges or goal not in self.edges:
            raise ValueError("Start and goal must be active hosts")
        since = perf_counter()
        order = []
        if algorithm in {"bfs", "dfs"}:
            queue = deque([(start, [start], 0)])
            seen = set()
            while queue:
                name, path, cost = queue.popleft() if algorithm == "bfs" else queue.pop()
                if name in seen:
                    continue
                seen.add(name)
                order.append(name)
                if name == goal:
                    break
                for neighbor in sorted(self.edges[name], reverse=algorithm == "dfs"):
                    if neighbor not in seen:
                        queue.append((neighbor, [*path, neighbor], cost + self.edges[name][neighbor]))
            else:
                path, cost = [], None
        elif algorithm in {"ucs", "astar"}:
            lower = self.distances(goal, reverse=True) if algorithm == "astar" else {}
            queue = [(lower.get(start, 0) * self.minimum_cost, 0, start, [start])]
            best = {start: 0}
            while queue:
                _, cost, name, path = heappop(queue)
                if cost != best[name]:
                    continue
                order.append(name)
                if name == goal:
                    break
                for neighbor, step in sorted(self.edges[name].items()):
                    if algorithm == "astar" and neighbor not in lower:
                        continue
                    candidate = cost + step
                    if candidate < best.get(neighbor, float("inf")):
                        best[neighbor] = candidate
                        priority = candidate + (lower[neighbor] * self.minimum_cost if algorithm == "astar" else 0)
                        heappush(queue, (priority, candidate, neighbor, [*path, neighbor]))
            else:
                path, cost = [], None
        else:
            raise ValueError("Unsupported algorithm")
        return {"algorithm": algorithm, "found": bool(path), "path": path, "total_cost": cost,
                "hops": len(path) - 1 if path else None, "nodes_expanded": len(order), "traversal_order": order,
                "execution_time_ms": round((perf_counter() - since) * 1_000, 4)}

    def describe(self, start, goal):
        edge_count = sum(len(edges) for edges in self.edges.values())
        return {
            "initial_state": start,
            "goal_state": goal,
            "state_space_size": len(self.hosts),
            "active_transitions": edge_count,
            "cost_model": "CVSS-derived effort: max(1, round(11 - CVSS(target))) + link_friction",
            "heuristic": f"Admissible lower bound: h(n) = min_hops(n, goal) * {self.minimum_cost}",
        }


def containment(hosts, links, start, goal):
    base = SearchProblem(hosts, links)
    baseline = base.search(start, goal, "astar")["total_cost"]
    if baseline is None or start == goal:
        return {"baseline_cost": baseline, "options": []}
    relevant = set(base.distances(start)) & set(base.distances(goal, reverse=True))
    options = []
    candidates = [("host", name, name) for name in sorted(relevant - {start, goal})]
    candidates.extend(
        ("link", row["id"], f"{row['source_host']} -> {row['target_host']}"
         + (f" ({row['protocol']}/{row['port']})" if row.get("protocol") and row.get("port") else ""))
        for row in links
        if row["source_host"] in relevant and row["target_host"] in base.edges[row["source_host"]]
        and row["target_host"] in relevant and not row["is_blocked"]
    )
    for kind, value, label in candidates:
        problem = SearchProblem(hosts, links, excluded_host=value if kind == "host" else None,
                                excluded_link=value if kind == "link" else None)
        cost = problem.search(start, goal, "astar")["total_cost"]
        options.append({"type": kind, "target": value, "label": label, "remaining_cost": cost,
                        "disconnected": cost is None,
                        "cost_increase": None if cost is None else cost - baseline})
    options.sort(key=lambda item: (not item["disconnected"], -(item["cost_increase"] or 0)))
    return {"baseline_cost": baseline, "options": options}


def render_svg(hosts, links, path=()):
    by_name = {row["name"]: row for row in hosts}
    selected = set(zip(path, path[1:]))
    width = max((row["x"] for row in hosts), default=600) + 110
    height = max((row["y"] for row in hosts), default=400) + 70
    pieces = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" aria-label="Network topology">']
    for row in links:
        pair = (row["source_host"], row["target_host"])
        if row["is_blocked"] or any(name not in by_name or by_name[name]["is_isolated"] for name in pair):
            continue
        a, b = (by_name[name] for name in pair)
        color = "#34c47c" if pair in selected else "#61636b"
        pieces.append(f'<line x1="{a["x"]}" y1="{a["y"]}" x2="{b["x"]}" y2="{b["y"]}" stroke="{color}" stroke-width="3"/>')
    for row in hosts:
        x, y = row["x"], row["y"]
        label = escape(row["name"][:25])
        color = "#dba03a" if row["is_isolated"] else "#34c47c" if row["name"] in path else "#d95862"
        pieces.append(f'<circle cx="{x}" cy="{y}" r="9" fill="{color}"/>')
        pieces.append(f'<text x="{x}" y="{y + 28}" text-anchor="middle" fill="#e4e5e8" font-size="13">{label}</text>')
    return "".join([*pieces, "</svg>"])
