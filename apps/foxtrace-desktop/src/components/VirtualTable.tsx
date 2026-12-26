import React, { useCallback, useEffect, useRef, useState } from "react";

export interface VirtualColumn<T> {
  key: string;
  header: string;
  width: string;
  align?: "left" | "right";
  render: (row: T, index: number) => React.ReactNode;
}

interface VirtualTableProps<T> {
  rows: readonly T[];
  columns: readonly VirtualColumn<T>[];
  rowHeight?: number;
  overscan?: number;
  getRowKey: (row: T, index: number) => string | number;
  selectedKey?: string | number | null;
  onSelectRow?: (row: T, index: number) => void;
  emptyMessage?: string;
}

export function VirtualTable<T>({
  rows,
  columns,
  rowHeight = 24,
  overscan = 10,
  getRowKey,
  selectedKey,
  onSelectRow,
  emptyMessage = "No rows match current filter.",
}: VirtualTableProps<T>) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(480);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;

    const updateHeight = () => {
      setViewportHeight(el.clientHeight || 480);
    };
    updateHeight();

    if (typeof ResizeObserver !== "undefined") {
      const observer = new ResizeObserver(updateHeight);
      observer.observe(el);
      return () => observer.disconnect();
    }
    return undefined;
  }, []);

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  const totalHeight = rows.length * rowHeight;
  const startIdx = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const visibleCount = Math.ceil(viewportHeight / rowHeight) + overscan * 2;
  const endIdx = Math.min(rows.length, startIdx + visibleCount);

  const visibleSlice = rows.slice(startIdx, endIdx);

  return (
    <div className="vtable" role="grid" aria-rowcount={rows.length}>
      <div className="vtable-head" role="row">
        {columns.map((col) => (
          <div
            key={col.key}
            className={`vtable-cell${col.align === "right" ? " align-right" : ""}`}
            role="columnheader"
            style={{
              width: col.width,
              flex: col.width === "flex" ? "1 1 0" : undefined,
            }}
          >
            {col.header}
          </div>
        ))}
      </div>

      <div className="vtable-viewport" ref={viewportRef} onScroll={handleScroll}>
        {rows.length === 0 ? (
          <div className="empty-state">{emptyMessage}</div>
        ) : (
          <div style={{ height: `${totalHeight}px`, position: "relative" }}>
            {visibleSlice.map((row, offset) => {
              const idx = startIdx + offset;
              const key = getRowKey(row, idx);
              const isSelected =
                selectedKey !== undefined && selectedKey !== null && key === selectedKey;
              return (
                <div
                  key={key}
                  role="row"
                  aria-selected={isSelected}
                  className={`vtable-row${idx % 2 === 1 ? " alt" : ""}${isSelected ? " selected" : ""}`}
                  style={{
                    height: `${rowHeight}px`,
                    transform: `translateY(${idx * rowHeight}px)`,
                  }}
                  onClick={() => onSelectRow?.(row, idx)}
                >
                  {columns.map((col) => (
                    <div
                      key={col.key}
                      className={`vtable-cell${col.align === "right" ? " align-right" : ""}`}
                      role="gridcell"
                      style={{
                        width: col.width,
                        flex: col.width === "flex" ? "1 1 0" : undefined,
                      }}
                    >
                      {col.render(row, idx)}
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
