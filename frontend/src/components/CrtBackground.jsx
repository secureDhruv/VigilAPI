import { useEffect, useRef } from 'react'
import './CrtBackground.css'

const CHARS = '01{}[]<>/\\;:$#@*ABCDEF'

export function CrtBackground({ speed = 1, opacity = 0.5 }) {
  const canvasRef = useRef(null)

  useEffect(() => {
    const canvas = canvasRef.current
    const ctx = canvas.getContext('2d')
    let width, height, cols, drops
    const fontSize = 14

    function resize() {
      width = canvas.width = window.innerWidth
      height = canvas.height = window.innerHeight
      cols = Math.floor(width / fontSize)
      drops = new Array(cols).fill(0).map(() => Math.random() * -50)
    }
    resize()
    window.addEventListener('resize', resize)

    let frame
    function draw() {
      ctx.fillStyle = 'rgba(11, 15, 14, 0.15)'
      ctx.fillRect(0, 0, width, height)
      ctx.font = `${fontSize}px monospace`

      for (let i = 0; i < cols; i++) {
        const char = CHARS[Math.floor(Math.random() * CHARS.length)]
        const y = drops[i] * fontSize
        ctx.fillStyle = y < fontSize * 2 ? '#d7e0dc' : 'rgba(57, 217, 138, 0.35)'
        ctx.fillText(char, i * fontSize, y)
        if (y > height && Math.random() > 0.975) drops[i] = 0
        drops[i] += 0.3 * speed
      }
      frame = requestAnimationFrame(draw)
    }
    draw()

    return () => {
      cancelAnimationFrame(frame)
      window.removeEventListener('resize', resize)
    }
  }, [speed])

  return (
    <div className="crt-wrapper" style={{ opacity }}>
      <canvas ref={canvasRef} className="crt-canvas" />
      <div className="crt-scanlines" />
      <div className="crt-vignette" />
    </div>
  )
}