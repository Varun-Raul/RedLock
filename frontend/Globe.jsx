import { useEffect, useRef } from 'react'

// Orthographic particle globe with a fixed seed so the pattern survives a resize.
export default function Globe({ focus = -1 }) {
  const canvas = useRef(null)
  const selected = useRef(focus)
  useEffect(() => { selected.current = focus }, [focus])
  useEffect(() => {
    const surface = canvas.current
    const ctx = surface.getContext('2d')
    const motion = matchMedia('(prefers-reduced-motion: reduce)')
    const points = []
    for (let i = 0; i < 4200; i++) {
      const y = 1 - 2 * i / 4200
      const angle = i * 2.39996
      const r = Math.sqrt(1 - y*y)
      const x = Math.cos(angle)*r, z = Math.sin(angle)*r
      const terrain = Math.sin(8*x + 4*z) + Math.cos(7*y - 3*x) + Math.sin(10*z + 5*y)
      if (terrain > 0 || i % 5 === 0) points.push({ x,y,z })
    }
    ctx.setTransform(2,0,0,2,600,320)
    let frame, last = -100
    function draw(time) {
      if (!motion.matches) frame = requestAnimationFrame(draw)
      if (time - last < 33 || document.hidden) return
      last = time
      ctx.clearRect(-300,-160,600,320)
      const angle = motion.matches ? 0 : time / 9000
      const cos = Math.cos(angle), sin = Math.sin(angle)
      const glow = ctx.createRadialGradient(0,0,15,0,0,145)
      glow.addColorStop(0,'#182957')
      glow.addColorStop(.67,'#204a88')
      glow.addColorStop(.69,'#588dff66')
      glow.addColorStop(1,'#376bf900')
      ctx.fillStyle = glow
      ctx.fillRect(-150,-150,300,300)
      for (const p of points) {
        const z = p.z*cos - p.x*sin
        if (z < 0) continue
        ctx.fillStyle = z > .5 ? '#9debff' : '#649fff'
        ctx.fillRect(99*(p.x*cos+p.z*sin),99*p.y,1.6,1.6)
      }
      for (let i=0; i<4; i++) {
        ctx.save()
        ctx.rotate((i-1.5)*.46)
        const radius = 173 + i*8
        ctx.strokeStyle = selected.current===i ? '#7cfff7' : '#87afff69'
        ctx.beginPath()
        ctx.ellipse(0,0,radius,46,0,0,Math.PI*2)
        ctx.stroke()
        const t = angle * (i+2) + i*1.6
        ctx.fillStyle = i===2 ? '#ffac73' : '#8df7ff'
        ctx.shadowColor = ctx.fillStyle
        ctx.shadowBlur = 15
        ctx.beginPath()
        ctx.arc(radius*Math.cos(t),46*Math.sin(t),selected.current===i?6:3,0,Math.PI*2)
        ctx.fill()
        ctx.restore()
      }
    }
    function restart() {
      cancelAnimationFrame(frame)
      last = -100
      draw(performance.now())
    }
    restart()
    motion.addEventListener('change',restart)
    document.addEventListener('visibilitychange',restart)
    return () => {
      cancelAnimationFrame(frame)
      motion.removeEventListener('change',restart)
      document.removeEventListener('visibilitychange',restart)
    }
  }, [])
  return <canvas aria-hidden="true" className="globe" width="1200" height="640" ref={canvas}/>
}
