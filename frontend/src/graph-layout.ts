import cytoscape, {type ElementDefinition} from 'cytoscape'

export type GraphPositions = Record<string, {x: number; y: number}>
export type GraphLayout = {positions: GraphPositions; dense: boolean}
export type GraphLayoutInput = {elements: ElementDefinition[]; focus?: string}

self.onmessage = (event: MessageEvent<GraphLayoutInput>) => {
  const {elements, focus} = event.data
  const nodes = elements.filter(element => element.data.source == null)
  const dense = nodes.length > 3 && 4 * (elements.length - nodes.length) >= nodes.length * (nodes.length - 1)
  if (focus || dense) {
    const ring = nodes.filter(node => node.data.id !== focus)
    const radius = Math.max(140, ring.length * 18)
    const positions: GraphPositions = Object.fromEntries(ring.map(({data}, index) => {
      const angle = 2 * Math.PI * index / ring.length - Math.PI / 2
      return [data.id!, {x: radius * Math.cos(angle), y: radius * Math.sin(angle)}]
    }))
    if (focus) positions[focus] = {x: 0, y: 0}
    self.postMessage({positions, dense} satisfies GraphLayout)
    return
  }
  const view = cytoscape({headless: true, styleEnabled: true, elements, layout: {name: 'preset'},
    style: [{selector: 'node', style: {width: 'data(size)', height: 'data(size)'}}]})
  try {
    view.layout({name: 'cose', animate: false, fit: false, randomize: true, nodeRepulsion: () => 300000,
      idealEdgeLength: () => 150, numIter: 600}).run()
    const positions: GraphPositions = Object.fromEntries(view.nodes().map(node => [node.id(), node.position()]))
    self.postMessage({positions, dense: false} satisfies GraphLayout)
  } finally {
    view.destroy()
  }
}
