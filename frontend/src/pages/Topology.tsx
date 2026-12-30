import React, { useEffect, useState, useCallback } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { useAuth } from '../lib/auth/auth-context'
import { Compass, Cpu, Database, Monitor, ServerCrash } from 'lucide-react'
import ReactFlow, {
  MiniMap,
  Controls,
  Background,
  useNodesState,
  useEdgesState,
  MarkerType,
  Node,
  Edge,
  Position,
  Handle
} from 'reactflow'
import 'reactflow/dist/style.css'
import dagre from 'dagre'

const CustomDeviceNode = ({ data }: { data: { status?: string; type?: string; label?: string } }) => {
  const isOnline = data.status === 'ONLINE'

  const renderIcon = (type: string) => {
    switch (type) {
      case 'ROUTER':
      case 'SWITCH':
        return <Compass className="w-4 h-4 text-blue-400" />
      case 'NAS':
        return <Database className="w-4 h-4 text-emerald-400" />
      case 'SERVER':
        return <Cpu className="w-4 h-4 text-sky-400" />
      default:
        return <Monitor className="w-4 h-4 text-text-secondary" />
    }
  }

  return (
    <div
      className={`px-3 py-2 rounded-lg border bg-bg-surface flex items-center gap-2.5 w-48 shadow-md ${
        isOnline ? 'border-emerald-500/40' : 'border-red-500/40'
      }`}
    >
      <Handle type="target" position={Position.Top} className="w-1.5 h-1.5 bg-zinc-500 border-none" />
      <div className="p-1.5 rounded bg-bg-surface-raised border border-border-subtle shrink-0">
        {isOnline ? renderIcon(data.type || '') : <ServerCrash className="w-4 h-4 text-red-400" />}
      </div>
      <div className="flex flex-col min-w-0">
        <div className="flex items-center gap-1.5">
          <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${isOnline ? 'bg-emerald-400' : 'bg-red-400'}`} />
          <span className="font-medium text-xs text-text-primary truncate" title={data.label}>
            {data.label}
          </span>
        </div>
        <span className="text-[11px] text-text-muted truncate">{data.type}</span>
      </div>
      <Handle type="source" position={Position.Bottom} className="w-1.5 h-1.5 bg-zinc-500 border-none" />
    </div>
  )
}

const nodeTypes = {
  customDevice: CustomDeviceNode,
}

const nodeWidth = 200
const nodeHeight = 68

const getLayoutedElements = (nodes: Node[], edges: Edge[], direction = 'TB') => {
  const dagreGraph = new dagre.graphlib.Graph()
  dagreGraph.setDefaultEdgeLabel(() => ({}))
  const isHorizontal = direction === 'LR'
  dagreGraph.setGraph({ rankdir: direction })

  nodes.forEach((node) => {
    dagreGraph.setNode(node.id, { width: nodeWidth, height: nodeHeight })
  })

  edges.forEach((edge) => {
    dagreGraph.setEdge(edge.source, edge.target)
  })

  dagre.layout(dagreGraph)

  nodes.forEach((node) => {
    const nodeWithPosition = dagreGraph.node(node.id)
    node.targetPosition = isHorizontal ? Position.Left : Position.Top
    node.sourcePosition = isHorizontal ? Position.Right : Position.Bottom

    node.position = {
      x: nodeWithPosition.x - nodeWidth / 2,
      y: nodeWithPosition.y - nodeHeight / 2,
    }

    return node
  })

  return { nodes, edges }
}

export const Topology: React.FC = () => {
  const { apiClient } = useAuth()
  const navigate = useNavigate()

  const [nodes, setNodes, onNodesChange] = useNodesState([])
  const [edges, setEdges, onEdgesChange] = useEdgesState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    apiClient<{ nodes: Array<{ id: string; data: Record<string, unknown> }>; edges: Array<{ id: string; source: string; target: string; animated?: boolean }> }>('/api/topology')
      .then((data) => {
        const initialNodes: Node[] = data.nodes.map((n) => ({
          id: n.id,
          type: 'customDevice',
          position: { x: 0, y: 0 },
          data: { ...n.data, deviceId: n.id }
        }))

        const initialEdges: Edge[] = data.edges.map((e) => ({
          ...e,
          animated: e.animated !== undefined ? e.animated : true,
          style: { stroke: '#52525b', strokeWidth: 1.5, strokeDasharray: e.id.startsWith('virtual-') ? '4 4' : '0' },
          labelStyle: { fill: '#a1a1aa', fontWeight: 600 },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 16,
            height: 16,
            color: '#52525b',
          },
        }))

        const { nodes: layoutedNodes, edges: layoutedEdges } = getLayoutedElements(
          initialNodes,
          initialEdges,
          'TB'
        )

        setNodes(layoutedNodes)
        setEdges(layoutedEdges)
      })
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [apiClient, setEdges, setNodes])

  const onNodeDoubleClick = useCallback(
    (_: React.MouseEvent, node: Node) => {
      void navigate({ to: '/devices/$id', params: { id: node.data.deviceId } })
    },
    [navigate]
  )

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center h-64 text-center">
        <div className="w-6 h-6 rounded-full border-2 border-accent-primary border-t-transparent animate-spin mb-2" />
        <p className="text-xs text-text-secondary">Loading network topology...</p>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-[calc(100vh-3.5rem)] space-y-3">
      <div className="flex items-center justify-between pb-2 border-b border-border-subtle shrink-0">
        <div className="flex items-baseline gap-3">
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Network Map</h1>
          <span className="text-xs text-text-secondary">Double-click a node to open device details</span>
        </div>
        <span className="font-mono text-xs text-text-muted">{nodes.length} nodes · {edges.length} links</span>
      </div>

      <div className="flex-1 w-full bg-[#09090b] rounded-lg border border-border-subtle overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeDoubleClick={onNodeDoubleClick}
          nodeTypes={nodeTypes}
          fitView
          attributionPosition="bottom-right"
        >
          <Background color="#27272a" gap={20} size={1} />
          <Controls className="bg-bg-surface border-border-subtle fill-text-primary" />
          <MiniMap
            nodeColor={(n) => n.data.status === 'ONLINE' ? '#22c55e' : '#ef4444'}
            maskColor="rgba(9, 9, 11, 0.75)"
            className="bg-bg-surface border-border-subtle rounded-md"
          />
        </ReactFlow>
      </div>
    </div>
  )
}
