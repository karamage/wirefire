// Draws the app icon: swift Scripts/make-icon.swift <out.iconset>
import AppKit

let out = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

func color(_ hex: Int, _ alpha: Double = 1) -> NSColor {
    NSColor(srgbRed: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, alpha: alpha)
}

/// Draws on a 1024-point canvas.
func draw() {
    let plate = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowColor = .black.withAlphaComponent(0.35)
    shadow.shadowBlurRadius = 22
    shadow.shadowOffset = NSSize(width: 0, height: -10)
    shadow.set()
    color(0x141B2E).setFill()
    plate.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(colors: [color(0x0F1424), color(0x25304E)])!.draw(in: plate, angle: 90)
    plate.addClip()

    let flame = NSBezierPath()
    flame.move(to: NSPoint(x: 512, y: 232))
    flame.curve(to: NSPoint(x: 302, y: 446), controlPoint1: NSPoint(x: 384, y: 232), controlPoint2: NSPoint(x: 302, y: 326))
    flame.curve(to: NSPoint(x: 432, y: 668), controlPoint1: NSPoint(x: 302, y: 548), controlPoint2: NSPoint(x: 384, y: 584))
    flame.curve(to: NSPoint(x: 500, y: 822), controlPoint1: NSPoint(x: 462, y: 718), controlPoint2: NSPoint(x: 484, y: 768))
    flame.curve(to: NSPoint(x: 640, y: 616), controlPoint1: NSPoint(x: 582, y: 778), controlPoint2: NSPoint(x: 632, y: 700))
    flame.curve(to: NSPoint(x: 664, y: 676), controlPoint1: NSPoint(x: 652, y: 632), controlPoint2: NSPoint(x: 662, y: 652))
    flame.curve(to: NSPoint(x: 722, y: 446), controlPoint1: NSPoint(x: 704, y: 610), controlPoint2: NSPoint(x: 722, y: 530))
    flame.curve(to: NSPoint(x: 512, y: 232), controlPoint1: NSPoint(x: 722, y: 326), controlPoint2: NSPoint(x: 640, y: 232))
    flame.close()
    NSGradient(colors: [color(0xF0432B), color(0xF98A2B), color(0xFFD25E)])!.draw(in: flame, angle: 90)

    // The wire: a pulse that crosses the flame, cut out by a dark edge so it reads at any size.
    let wire = NSBezierPath()
    wire.lineJoinStyle = .round
    wire.lineCapStyle = .round
    wire.move(to: NSPoint(x: 60, y: 430))
    for p in [(392, 430), (446, 540), (520, 318), (584, 474), (622, 430), (964, 430)] { wire.line(to: NSPoint(x: p.0, y: p.1)) }
    wire.lineWidth = 66
    color(0x161D33).setStroke()
    wire.stroke()
    wire.lineWidth = 30
    color(0xF4F7FF).setStroke()
    wire.stroke()
}

for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = points * scale
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4,
                                   hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        let context = NSGraphicsContext(bitmapImageRep: rep)!
        NSGraphicsContext.current = context
        context.cgContext.scaleBy(x: Double(pixels) / 1024, y: Double(pixels) / 1024)
        draw()
        NSGraphicsContext.restoreGraphicsState()
        try rep.representation(using: .png, properties: [:])!.write(to: out.appendingPathComponent("icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"))
    }
}
