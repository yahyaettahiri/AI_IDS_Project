'use client'

import React, { useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import { 
  Menu, Shield, Activity, Brain, Zap, 
  Github, Twitter, Linkedin, Moon, Sun, Bell, BellOff
} from 'lucide-react'
import { cn } from '../utils/cn'
import { useWebSocket } from '../hooks/useWebSocket'

interface LayoutProps {
  children: React.ReactNode
}

const navigation = [
  { name: 'Dashboard', href: '#dashboard', icon: Activity },
  { name: 'Network Map', href: '#network', icon: Zap },
  { name: 'Attack Simulator', href: '#simulator', icon: Brain },
  { name: 'Model Info', href: '#model', icon: Shield },
]

export const Layout = ({ children }: LayoutProps) => {
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [darkMode, setDarkMode] = useState(() => {
    if (typeof window !== 'undefined') {
      return localStorage.getItem('ids-theme') !== 'light'
    }
    return true
  })
  const [notifications, setNotifications] = useState(true)
  const { isConnected, alerts } = useWebSocket()

  useEffect(() => {
    document.documentElement.classList.toggle('light', !darkMode)
    localStorage.setItem('ids-theme', darkMode ? 'dark' : 'light')
  }, [darkMode])
  
  const unreadAlerts = alerts.filter(a => a.severity === 'critical' || a.severity === 'high').length

  return (
    <div className="min-h-screen bg-cyber-bg flex">
      {/* Background glow */}
      <div className="fixed inset-0 bg-[radial-gradient(ellipse_at_center,_rgba(0,212,255,0.08)_0%,_transparent_70%)] pointer-events-none" />
      <div className="fixed top-0 left-1/2 -translate-x-1/2 w-[600px] h-[600px] bg-gradient-to-br from-cyber-primary/10 via-transparent to-cyber-secondary/10 rounded-full blur-3xl pointer-events-none" />
      
      {/* Mobile sidebar backdrop */}
      {sidebarOpen && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 bg-black/50 z-40 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed left-0 top-0 h-full w-64 glass-card border-r border-cyber-border/50 z-50 flex flex-col transition-transform duration-300 lg:static lg:translate-x-0 lg:shrink-0 lg:min-h-screen",
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        {/* Logo */}
        <div className="p-4 border-b border-cyber-border/50">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-gradient-to-br from-cyber-primary to-cyber-secondary rounded-xl">
              <Shield className="w-6 h-6 text-cyber-bg" />
            </div>
            <div>
              <h1 className="font-bold text-cyber-text">Cybershield IDS</h1>
              <p className="text-xs text-cyber-textMuted">Intrusion Detection System</p>
            </div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 p-4 space-y-1 overflow-y-auto">
          {navigation.map((item) => (
            <a
              key={item.name}
              href={item.href}
              className={cn(
                'flex items-center gap-3 px-3 py-2.5 rounded-xl transition-all duration-200',
                'text-cyber-textSecondary hover:text-cyber-text hover:bg-cyber-bgSecondary/50'
              )}
            >
              <item.icon className="w-5 h-5" />
              <span className="font-medium">{item.name}</span>
            </a>
          ))}
        </nav>

        {/* Sidebar footer */}
        <div className="p-4 border-t border-cyber-border/50 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-cyber-textMuted">Theme</span>
            <button
              onClick={() => setDarkMode(!darkMode)}
              className="p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors"
            >
              {darkMode ? <Sun className="w-5 h-5 text-cyber-warning" /> : <Moon className="w-5 h-5 text-cyber-primary" />}
            </button>
          </div>
          
          <div className="flex items-center justify-between">
            <span className="text-xs text-cyber-textMuted">Notifications</span>
            <button
              onClick={() => setNotifications(!notifications)}
              className="p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors"
            >
              {notifications ? <Bell className="w-5 h-5 text-cyber-primary" /> : <BellOff className="w-5 h-5 text-cyber-textMuted" />}
            </button>
          </div>

          <div className="pt-2 border-t border-cyber-border/50">
            <p className="text-xs text-cyber-textMuted text-center mb-3">Connect</p>
            <div className="flex items-center justify-center gap-3">
              <a href="https://github.com" target="_blank" rel="noopener noreferrer" className="p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors text-cyber-textMuted hover:text-cyber-primary">
                <Github className="w-5 h-5" />
              </a>
              <a href="https://twitter.com" target="_blank" rel="noopener noreferrer" className="p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors text-cyber-textMuted hover:text-cyber-primary">
                <Twitter className="w-5 h-5" />
              </a>
              <a href="https://linkedin.com" target="_blank" rel="noopener noreferrer" className="p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors text-cyber-textMuted hover:text-cyber-primary">
                <Linkedin className="w-5 h-5" />
              </a>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-h-screen min-w-0">
        {/* Top Bar */}
        <header className="sticky top-0 z-30 glass-panel border-b border-cyber-border/50 backdrop-blur-xl">
          <div className="flex items-center justify-between h-16 px-4 md:px-6">
            {/* Mobile menu button */}
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors"
            >
              <Menu className="w-6 h-6 text-cyber-text" />
            </button>

            {/* Page title */}
            <div className="flex-1 lg:hidden text-center">
              <h1 className="font-bold text-cyber-text">Cybershield IDS</h1>
            </div>

            {/* Right side */}
            <div className="flex items-center gap-4">
              {/* Connection status */}
              <div className="hidden md:flex items-center gap-2 px-3 py-1.5 rounded-full bg-cyber-bgSecondary border border-cyber-border/50">
                <div className={cn(
                  'w-2 h-2 rounded-full',
                  isConnected ? 'bg-cyber-success animate-pulse' : 'bg-cyber-danger'
                )} />
                <span className="text-xs font-mono text-cyber-textSecondary">
                  {isConnected ? 'Connected' : 'Disconnected'}
                </span>
              </div>

              {/* Alert badge */}
              {unreadAlerts > 0 && notifications && (
                <motion.div
                  animate={{ scale: [1, 1.1, 1] }}
                  transition={{ duration: 2, repeat: Infinity }}
                  className="relative"
                >
                  <button className="p-2 rounded-lg bg-cyber-danger/20 border border-cyber-danger/30 text-cyber-danger hover:bg-cyber-danger/30 transition-colors">
                    <Bell className="w-5 h-5" />
                  </button>
                  <span className="absolute -top-1 -right-1 w-5 h-5 bg-cyber-danger text-white text-xs font-bold rounded-full flex items-center justify-center">
                    {unreadAlerts > 9 ? '9+' : unreadAlerts}
                  </span>
                </motion.div>
              )}

              {/* Dark mode toggle (desktop) */}
              <button
                onClick={() => setDarkMode(!darkMode)}
                className="hidden md:flex p-2 rounded-lg bg-cyber-bgSecondary hover:bg-cyber-bgCard transition-colors"
              >
                {darkMode ? <Sun className="w-5 h-5 text-cyber-warning" /> : <Moon className="w-5 h-5 text-cyber-primary" />}
              </button>
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 p-4 md:p-6 lg:p-8">
          <div className="max-w-7xl mx-auto w-full">
            {children}
          </div>
        </main>

        {/* Footer */}
        <footer className="border-t border-cyber-border/50 py-4 px-6">
          <div className="max-w-7xl mx-auto flex items-center justify-between text-xs text-cyber-textMuted">
            <span>Cybershield IDS — Powered by XGBoost & CIC-IDS2017</span>
            <span className="font-mono">Real-time Threat Detection</span>
          </div>
        </footer>
      </div>
    </div>
  )
}
