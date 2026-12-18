export interface User {
  id: number
  email: string
  created_at: string
}

export interface Threat {
  id: number
  threat_id: string
  source: string
  threat_type: string
  title: string
  description: string
  severity: string
  confidence_score: number | null
  indicators: Record<string, unknown>
  metadata: Record<string, unknown>
  date_discovered: string | null
  date_added: string | null
  is_active: boolean
  is_bookmarked?: boolean
  bookmark_notes?: string | null
  bookmarked_at?: string
}

export interface Bookmark {
  id: number
  user_id: number
  threat_id: number
  notes: string | null
  created_at: string
}

export interface ThreatListResponse {
  threats: Threat[]
  total: number
  pages: number
  current_page: number
  per_page: number
}

export interface ThreatStats {
  total_threats: number
  recent_threats_7d: number
  by_source: Record<string, number>
  by_severity: Record<string, number>
  by_type: Record<string, number>
  daily_trends: {
    date: string
    count: number
  }[]
}

export interface AuthResponse {
  access_token: string
  user: User
  message?: string
}

export interface FeedSource {
  id: string
  name: string
  description: string
  type: string
  requires_api_key: boolean
}

export interface FeedSourcesResponse {
  sources: FeedSource[]
}

export interface FeedFetchResponse {
  message: string
  added: number
  total: number
}
