# ADR 0002: Problem Formulation & State Space
**Decision:** Model SQLite `hosts` and `links` as a formal 5-tuple `SearchProblem` with CVSS-derived effort costs and admissible lower-bound heuristic `h(n) = min_hops(n, goal) * MIN_EDGE_COST`.
