#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation
import ImageIO

func fail(_ message: String) -> Never {
    fputs("Error: \(message)\n", stderr)
    exit(1)
}

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate_icon.swift <output_iconset_dir> [master_artwork_png]\n", stderr)
    exit(1)
}

let iconsetURL = URL(fileURLWithPath: CommandLine.arguments[1])
let masterImage: CGImage? = {
    guard CommandLine.arguments.count >= 3 else { return nil }
    let url = URL(fileURLWithPath: CommandLine.arguments[2])
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let cgImg = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
        fail("Failed to load master artwork image at \(url.path)")
    }
    return cgImg
}()

do {
    try FileManager.default.createDirectory(at: iconsetURL, withIntermediateDirectories: true)
} catch {
    fail("Failed to create iconset directory \(iconsetURL.path): \(error.localizedDescription)")
}

/// Builds an Apple-style continuous rounded-rectangle squircle path for macOS app icons.
func makeSquirclePath(in rect: CGRect) -> CGPath {
    let radius = rect.width * 0.225
    let path = CGMutablePath()
    let minX = rect.minX, maxX = rect.maxX
    let minY = rect.minY, maxY = rect.maxY
    let r = radius
    let k: CGFloat = 1.28

    path.move(to: CGPoint(x: minX + r * k, y: minY))
    path.addLine(to: CGPoint(x: maxX - r * k, y: minY))
    path.addCurve(
        to: CGPoint(x: maxX, y: minY + r * k),
        control1: CGPoint(x: maxX - r * 0.36, y: minY),
        control2: CGPoint(x: maxX, y: minY + r * 0.36)
    )
    path.addLine(to: CGPoint(x: maxX, y: maxY - r * k))
    path.addCurve(
        to: CGPoint(x: maxX - r * k, y: maxY),
        control1: CGPoint(x: maxX, y: maxY - r * 0.36),
        control2: CGPoint(x: maxX - r * 0.36, y: maxY)
    )
    path.addLine(to: CGPoint(x: minX + r * k, y: maxY))
    path.addCurve(
        to: CGPoint(x: minX, y: maxY - r * k),
        control1: CGPoint(x: minX + r * 0.36, y: maxY),
        control2: CGPoint(x: minX, y: maxY - r * 0.36)
    )
    path.addLine(to: CGPoint(x: minX, y: minY + r * k))
    path.addCurve(
        to: CGPoint(x: minX + r * k, y: minY),
        control1: CGPoint(x: minX, y: minY + r * 0.36),
        control2: CGPoint(x: minX + r * 0.36, y: minY)
    )
    path.closeSubpath()
    return path
}

func aspectFillRect(imageWidth: Int, imageHeight: Int, targetRect: CGRect) -> CGRect {
    let imgW = max(1.0, CGFloat(imageWidth))
    let imgH = max(1.0, CGFloat(imageHeight))
    let scale = max(targetRect.width / imgW, targetRect.height / imgH)
    let drawW = imgW * scale
    let drawH = imgH * scale
    return CGRect(
        x: targetRect.midX - drawW / 2.0,
        y: targetRect.midY - drawH / 2.0,
        width: drawW,
        height: drawH
    )
}

func renderIcon(size: Int, master: CGImage?) -> Data {
    let s = CGFloat(size)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        fail("Unable to allocate NSBitmapImageRep for size \(size)")
    }
    rep.size = NSSize(width: s, height: s)

    NSGraphicsContext.saveGraphicsState()
    defer { NSGraphicsContext.restoreGraphicsState() }

    guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
        fail("Unable to create NSGraphicsContext for size \(size)")
    }
    NSGraphicsContext.current = nsCtx
    let ctx = nsCtx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    // Standard macOS Dock icon grid inset (~9.7%)
    let inset = s * 0.097
    let rect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let squircle = makeSquirclePath(in: rect)

    // Subtle macOS system drop shadow beneath squircle
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.016),
        blur: s * 0.032,
        color: NSColor.black.withAlphaComponent(0.28).cgColor
    )
    ctx.addPath(squircle)
    ctx.setFillColor(NSColor(calibratedRed: 0.06, green: 0.14, blue: 0.32, alpha: 1.0).cgColor)
    ctx.fillPath()
    ctx.restoreGState()

    // Clipped artwork inside macOS squircle
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    if let master {
        // Aspect-fill crop with 1.5% edge bleed so non-square or square artwork fills the squircle cleanly without stretching
        let bleed = rect.width * 0.015
        let targetRect = rect.insetBy(dx: -bleed, dy: -bleed)
        let drawRect = aspectFillRect(imageWidth: master.width, imageHeight: master.height, targetRect: targetRect)
        ctx.draw(master, in: drawRect)
    } else {
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bgColors = [
            NSColor(calibratedRed: 0.07, green: 0.28, blue: 0.56, alpha: 1.0).cgColor,
            NSColor(calibratedRed: 0.05, green: 0.13, blue: 0.32, alpha: 1.0).cgColor,
            NSColor(calibratedRed: 0.03, green: 0.07, blue: 0.19, alpha: 1.0).cgColor
        ] as CFArray
        guard let bgGrad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.55, 1.0]) else {
            fail("Unable to create background gradient")
        }
        ctx.drawLinearGradient(bgGrad, start: CGPoint(x: rect.midX, y: rect.maxY), end: CGPoint(x: rect.midX, y: rect.minY), options: [])

        let glowColors = [
            NSColor(calibratedRed: 0.26, green: 0.92, blue: 0.74, alpha: 0.55).cgColor,
            NSColor(calibratedRed: 0.20, green: 0.74, blue: 0.95, alpha: 0.18).cgColor,
            NSColor.clear.cgColor
        ] as CFArray
        guard let glow = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 0.45, 1.0]) else {
            fail("Unable to create radial glow gradient")
        }
        ctx.drawRadialGradient(
            glow,
            startCenter: CGPoint(x: rect.midX, y: rect.midY),
            startRadius: 0,
            endCenter: CGPoint(x: rect.midX, y: rect.midY),
            endRadius: rect.width * 0.48,
            options: []
        )

        let panelW = rect.width * 0.24
        let panelH = rect.height * 0.56
        let gap = rect.width * 0.11
        let y0 = rect.midY - panelH / 2
        let leftRect = CGRect(x: rect.midX - gap / 2 - panelW, y: y0, width: panelW, height: panelH)
        let rightRect = CGRect(x: rect.midX + gap / 2, y: y0, width: panelW, height: panelH)
        for pRect in [leftRect, rightRect] {
            let pPath = CGPath(roundedRect: pRect, cornerWidth: panelW * 0.36, cornerHeight: panelW * 0.36, transform: nil)
            ctx.addPath(pPath)
            ctx.setFillColor(NSColor.white.withAlphaComponent(0.24).cgColor)
            ctx.fillPath()
            ctx.addPath(pPath)
            ctx.setStrokeColor(NSColor.white.withAlphaComponent(0.50).cgColor)
            ctx.setLineWidth(max(1.0, s * 0.012))
            ctx.strokePath()
        }

        let pillW = rect.width * 0.08
        let pillH = rect.height * 0.40
        let pillRect = CGRect(x: rect.midX - pillW / 2, y: rect.midY - pillH / 2, width: pillW, height: pillH)
        let pillPath = CGPath(roundedRect: pillRect, cornerWidth: pillW / 2, cornerHeight: pillW / 2, transform: nil)
        ctx.addPath(pillPath)
        ctx.setFillColor(NSColor(calibratedRed: 0.42, green: 0.96, blue: 0.78, alpha: 0.95).cgColor)
        ctx.fillPath()
    }

    // Subtle Apple Liquid Glass inner top rim highlight
    ctx.addPath(squircle)
    ctx.setStrokeColor(NSColor.white.withAlphaComponent(0.22).cgColor)
    ctx.setLineWidth(max(1.0, s * 0.010))
    ctx.strokePath()

    ctx.restoreGState()
    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        fail("Failed to encode PNG icon for size \(size)")
    }
    return pngData
}

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for (filename, px) in specs {
    let data = renderIcon(size: px, master: masterImage)
    do {
        try data.write(to: iconsetURL.appendingPathComponent(filename))
    } catch {
        fail("Failed to write \(filename): \(error.localizedDescription)")
    }
}
