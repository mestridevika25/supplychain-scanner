
import networkx as nx

ROOT = "__root__"


def build_graph(packages, direct):
    G = nx.DiGraph()
    G.add_node(ROOT)
    for pid, p in packages.items():
        G.add_node(pid, name=p.name, version=p.version, dev=p.dev)
    for d in direct:
        G.add_edge(ROOT, d)                 # your project -> packages you chose
    for pid, p in packages.items():
        for dep in p.deps:
            G.add_edge(pid, dep)            # package -> packages it needs
    return G


def analyse(G):
    """Per package: how deep it is, and how many other packages depend on it."""
    depth = nx.single_source_shortest_path_length(G, ROOT)
    info = {}
    for node in G.nodes:
        if node == ROOT:
            continue
        info[node] = {
            "depth": depth.get(node, 99),    # 1 = chosen by you, 2+ = hidden
            "affected": len(nx.ancestors(G, node) - {ROOT}),
        }
    return info


def path_to(G, node):
    """How did this package get into the project? e.g. 'express > qs'"""
    try:
        path = nx.shortest_path(G, ROOT, node)
    except nx.NetworkXNoPath:
        return "(unreachable)"
    return " > ".join(G.nodes[n]["name"] for n in path[1:])