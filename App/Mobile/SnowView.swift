import UIKit

/// The snow of Rawline Winter: soft dots and a few six-armed snowflakes that fall over everything in the window, sheets
/// included. Touches and VoiceOver pass through it. It moves with every frame of the screen; still under "Reduce Motion"
/// and in Low Power Mode, stopped while the app is in the background.
final class SnowView: UIView {
    private struct Flake {
        let layer: CALayer
        /// Where it started, as parts of the size, so a turn of the screen only spreads them anew.
        let x, y: CGFloat
        let radius, speed, sway, turn, phase: CGFloat
        /// Radians a second; only the snowflakes turn.
        var spin: CGFloat = 0
    }

    private var flakes: [Flake] = []
    private var link: CADisplayLink?
    private var last: CFTimeInterval = 0
    private var fallen: CGFloat = 0
    private var away = false

    /// Every themed view of a window asks for the same; the window keeps one.
    static func show(_ on: Bool, in window: UIWindow) {
        let there = window.subviews.first { $0 is SnowView }
        if !on { there?.removeFromSuperview(); return }
        guard there == nil else { return }
        let snow = SnowView(frame: window.bounds)
        snow.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        window.addSubview(snow)
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        isOpaque = false
        backgroundColor = .clear
        accessibilityElementsHidden = true
        // Sheets come into the window after it.
        layer.zPosition = 1000
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(left), name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.addObserver(self, selector: #selector(back), name: UIApplication.willEnterForegroundNotification, object: nil)
        center.addObserver(self, selector: #selector(changed), name: UIAccessibility.reduceMotionStatusDidChangeNotification, object: nil)
        center.addObserver(self, selector: #selector(changed), name: .NSProcessInfoPowerStateDidChange, object: nil)
    }

    required init?(coder: NSCoder) { nil }

    @objc private func left() { away = true; settle() }
    @objc private func back() { away = false; settle() }
    /// The power state's notice comes on any thread.
    @objc private func changed() { DispatchQueue.main.async { [weak self] in self?.settle() } }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        settle()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let area = bounds.width * bounds.height
        let dots = min(60, max(16, Int(area / 7000))), crystals = area < 450_000 ? 2 : 3
        if flakes.count != dots + crystals { scatter(dots, crystals) }
        place()
    }

    private func scatter(_ dots: Int, _ crystals: Int) {
        flakes.forEach { $0.layer.removeFromSuperlayer() }
        flakes = (0..<dots).map { _ in
            let radius = CGFloat.random(in: 0.8...1.9)
            let dot = CALayer()
            dot.bounds = CGRect(x: 0, y: 0, width: radius * 2, height: radius * 2)
            dot.cornerRadius = radius
            dot.backgroundColor = UIColor(red: 0xE1 / 255, green: 0xE8 / 255, blue: 1, alpha: .random(in: 70...180) / 255).cgColor
            layer.addSublayer(dot)
            return Flake(layer: dot, x: .random(in: 0...1), y: .random(in: 0...1), radius: radius, speed: .random(in: 9...29),
                         sway: .random(in: 6...16), turn: .random(in: 0.25...0.7), phase: .random(in: 0...(2 * .pi)))
        }
        // Each in a part of the width of its own, so that two never fall as one.
        flakes += (0..<crystals).map { index in
            let radius = CGFloat.random(in: 9...13), place = CGFloat(index) + CGFloat.random(in: 0.2...0.8)
            let degrees = CGFloat.random(in: 7...9) * (index.isMultiple(of: 2) ? 1 : -1)
            let crystal = Self.crystal(radius, scale: window?.screen.scale ?? 3)
            layer.addSublayer(crystal)
            return Flake(layer: crystal, x: place / CGFloat(crystals), y: .random(in: 0...1), radius: radius,
                         speed: .random(in: 13...22), sway: 18, turn: .random(in: 0.2...0.4), phase: .random(in: 0...(2 * .pi)),
                         spin: degrees * .pi / 180)
        }
    }

    /// A snowflake: six arms with two pairs of twigs each.
    private static func crystal(_ radius: CGFloat, scale: CGFloat) -> CAShapeLayer {
        let path = CGMutablePath()
        for arm in 0..<6 {
            let turn = CGAffineTransform(rotationAngle: .pi / 3 * CGFloat(arm)).scaledBy(x: radius, y: radius)
            path.move(to: .zero, transform: turn)
            path.addLine(to: CGPoint(x: 0, y: -1), transform: turn)
            for (from, size) in [(0.45, 0.3), (0.72, 0.2)] {
                for side in [-1.0, 1.0] {
                    path.move(to: CGPoint(x: 0, y: -from), transform: turn)
                    path.addLine(to: CGPoint(x: side * size * 0.8, y: -from - size * 0.6), transform: turn)
                }
            }
        }
        let layer = CAShapeLayer()
        layer.path = path
        layer.bounds = CGRect(x: -radius - 1, y: -radius - 1, width: radius * 2 + 2, height: radius * 2 + 2)
        layer.fillColor = nil
        layer.strokeColor = UIColor(red: 0xE1 / 255, green: 0xE8 / 255, blue: 1, alpha: 120 / 255).cgColor
        layer.lineWidth = 1.2
        layer.lineCap = .round
        // Drawn once: a frame only moves and turns the picture.
        layer.shouldRasterize = true
        layer.rasterizationScale = scale
        return layer
    }

    private func place() {
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        for flake in flakes {
            let height = bounds.height + flake.radius * 2
            let y = (flake.y * height + flake.speed * fallen).truncatingRemainder(dividingBy: max(1, height)) - flake.radius
            flake.layer.position = CGPoint(x: flake.x * bounds.width + flake.sway * sin(flake.turn * fallen + flake.phase), y: y)
            if flake.spin != 0 { flake.layer.setAffineTransform(CGAffineTransform(rotationAngle: flake.phase + flake.spin * fallen)) }
        }
        CATransaction.commit()
    }

    /// Falls only while somebody can see it and nothing asks for rest.
    private func settle() {
        let falling = window != nil && !away && !UIAccessibility.isReduceMotionEnabled && !ProcessInfo.processInfo.isLowPowerModeEnabled
        guard falling != (link != nil) else { return }
        link?.invalidate()
        link = nil
        guard falling else { return }
        last = 0
        let next = CADisplayLink(target: Ticker(self), selector: #selector(Ticker.tick))
        // All the frames the screen has: 120 a second on ProMotion.
        let most = Float(window?.screen.maximumFramesPerSecond ?? 60)
        next.preferredFrameRateRange = CAFrameRateRange(minimum: min(60, most), maximum: most, preferred: most)
        next.add(to: .main, forMode: .common)
        link = next
    }

    private func step(_ link: CADisplayLink) {
        // The time this frame is shown at. A pause of the main thread is no leap of the snow.
        if last > 0 { fallen += CGFloat(min(0.1, max(0, link.targetTimestamp - last))) }
        last = link.targetTimestamp
        place()
    }

    /// A display link keeps its target alive: this one lets the view go.
    private final class Ticker: NSObject {
        private weak var view: SnowView?
        init(_ view: SnowView) { self.view = view }

        @objc func tick(_ link: CADisplayLink) {
            guard let view else { return link.invalidate() }
            view.step(link)
        }
    }
}
