export type CanailleEvent = {
  at: string
  kind: 'refused' | 'request'
  tool: string
  /** The guard's reason, or the agent's own sentence for a request. */
  text: string
  /** For a request: how long the agent asks the permission for. */
  scope?: string
  /** For a request: what the owner answered. */
  answer?: string
}

declare module 'claude-code' {
  interface PluginState {
    canaille: { events: Shaped<CanailleEvent[]> }
  }
}
