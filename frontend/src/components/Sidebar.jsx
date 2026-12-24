import React, { useState } from 'react';
import {
  LayoutGrid,
  Layers,
  GlobeLock,
  AlertTriangle,
  Grid3x3,
  Server,
  ShieldCheck,
  Users,
  Cloud,
  FileText,
  Workflow,
  UserCog,
  Settings,
  ChevronRight,
  ChevronLeft,
} from 'lucide-react';
import { MENU_ITEMS } from '../data/socData';

const ICON_MAP = {
  LayoutGrid,
  Layers,
  GlobeLock,
  AlertTriangle,
  Grid3x3,
  Server,
  ShieldCheck,
  Users,
  Cloud,
  FileText,
  Workflow,
  UserCog,
  Settings,
};

export default function Sidebar({ activePage, onSelectPage, mobileOpen, onCloseMobile }) {
  const [expanded, setExpanded] = useState(false);

  const mainItems = MENU_ITEMS.filter((i) => i.section === 'main');
  const bottomItems = MENU_ITEMS.filter((i) => i.section === 'bottom');

  const showLabels = expanded || mobileOpen;

  const renderItem = (item) => {
    const Icon = ICON_MAP[item.icon] || LayoutGrid;
    const isActive = activePage === item.id;
    return (
      <button
        key={item.id}
        type="button"
        className={`nav-item-btn ${isActive ? 'active' : ''}`}
        onClick={() => {
          onSelectPage(item.id);
          if (onCloseMobile) onCloseMobile();
        }}
        aria-current={isActive ? 'page' : undefined}
      >
        <Icon size={18} strokeWidth={isActive ? 2.2 : 1.8} />
        {showLabels && (
          <>
            <span>{item.shortLabel}</span>
            {item.badge && <span className="nav-badge">{item.badge}</span>}
          </>
        )}
        <span className="nav-tooltip">{item.label}</span>
      </button>
    );
  };

  return (
    <>
      {mobileOpen && <div className="mobile-sidebar-backdrop" onClick={onCloseMobile} />}
      <aside className={`aegis-sidebar ${expanded ? 'expanded' : ''} ${mobileOpen ? 'mobile-open' : ''}`}>
      <div style={{ width: '100%' }}>
        <button
          type="button"
          className="sidebar-toggle-btn"
          onClick={() => setExpanded((prev) => !prev)}
          title={expanded ? 'Collapse menu' : 'Expand menu labels'}
        >
          {expanded ? <ChevronLeft size={15} /> : <ChevronRight size={15} />}
        </button>
        <nav className="sidebar-group" aria-label="Primary Navigation">
          {mainItems.map(renderItem)}
        </nav>
      </div>

      <div style={{ width: '100%' }}>
        <div className="sidebar-divider" />
        <nav className="sidebar-group" aria-label="Automation and Settings">
          {bottomItems.map(renderItem)}
        </nav>
      </div>
      </aside>
    </>
  );
}
