#include <flutter/runtime_effect.glsl>

uniform float turn;
uniform float breath;
uniform float blink;
uniform float reaction;
uniform sampler2D artwork;
uniform sampler2D continents;
uniform sampler2D clipFrame;
out vec4 fragColor;

const vec2 imageSize = vec2(1024.0, 1536.0);
const float pi = 3.14159265;

vec4 planet(vec2 p) {
    vec2 d = p - vec2(507.5, 715.5);
    float r = length(d);
    float button = distance(p, vec2(510.0, 709.0));
    if (r > 424.0 || button < 264.0) return vec4(0.0);

    // Reconstruct the faint sky under the printed continents, tapering
    // into the original paw glow, foreground orbit and lower hemisphere.
    float edge = 1.0 - smoothstep(422.0, 424.0, r);
    float glow = smoothstep(264.0, 304.0, button);
    float sky = 1.0 - smoothstep(610.0, 720.0, p.y - 145.0 * smoothstep(760.0, 870.0, p.x));
    float dx = p.x - 850.0;
    float orbitY = 605.0 - 0.74 * dx - 0.0015 * dx * dx;
    float orbit = smoothstep(775.0, 825.0, p.x) *
                  (1.0 - smoothstep(5.0, 10.0, abs(p.y - orbitY)));
    vec3 ocean = mix(vec3(66.0, 63.0, 86.0), vec3(78.0, 68.0, 91.0),
                     smoothstep(400.0, 840.0, p.y));
    ocean += vec3(9.0) * smoothstep(411.0, 423.0, r) * sky;
    vec3 base = texture(artwork, p / imageSize).rgb;
    base = mix(base, ocean / 255.0, sky * glow * (1.0 - orbit));

    // Orthographic sphere. Lighting stays fixed as longitude advances.
    vec2 xy = d / 423.0;
    float z = sqrt(max(0.0, 1.0 - dot(xy, xy)));
    float longitude = atan(xy.x, z);
    float latitude = asin(clamp(-xy.y, -1.0, 1.0));
    vec2 uv = vec2(fract(0.42 + longitude / (2.0 * pi) - turn),
                   0.5 - latitude / pi);
    float land = texture(continents, uv).r;
    // Let fine coastlines disappear into the limb before they can flicker.
    float light = (1.0 - smoothstep(290.0, 900.0, p.y)) * smoothstep(0.0, 0.26, z);
    base += land * light * glow * (1.0 - orbit) * vec3(21.0, 19.0, 17.0) / 255.0;
    return vec4(base * edge, edge);
}

vec3 coat(vec2 p) {
    vec3 base = texture(artwork, p / imageSize).rgb;
    if (reaction <= 0.0) return base;
    // The clips use the original 960 x 432 region of betty.png. Extend
    // its right edge to the window so the wag never ends in mid-air.
    vec2 q = p - vec2(32.0, 996.0);
    q.x -= 32.0 * smoothstep(820.0, 1024.0, p.x);
    vec3 frame = texture(clipFrame, q / vec2(960.0, 432.0)).rgb;
    float edge = smoothstep(80.0, 142.0, p.x) *
                 smoothstep(1000.0, 1020.0, p.y) *
                 (1.0 - smoothstep(1388.0, 1428.0, p.y));
    return mix(base, frame, reaction * edge);
}

vec3 eyelid(vec2 p, vec2 center, vec3 fur) {
    // Work along the tilted eye line. The upper lid sweeps down over
    // the stationary iris, meeting the lower lid in a shallow arc.
    vec2 d = p - center;
    float x = dot(d, vec2(0.97, -0.24)) / 21.0;
    float y = dot(d, vec2(0.24, 0.97));
    float arch = 1.0 - x * x;
    if (arch <= 0.0 || abs(y) > 25.0) return fur;
    float closed = 1.5 + 5.5 * arch;
    float upper = mix(2.0 - 23.0 * sqrt(arch), closed, blink);
    float lower = mix(3.0 + 16.0 * sqrt(arch), closed, blink);
    float cover = 1.0 - smoothstep(-1.0, 1.0, min(y - upper, lower - y));
    float mask = smoothstep(0.0, 0.25, arch) *
                 (1.0 - smoothstep(16.0, 25.0, abs(y)));
    // Pick up the individual brow's fur colour, keeping the muzzle in front.
    vec2 brow = p - vec2(0.24, 0.97) * (26.0 + 0.75 * y);
    vec3 lid = coat(brow);
    lid = mix(lid, vec3(0.37, 0.17, 0.11), 0.5);
    mask *= 1.0 - smoothstep(0.36, 0.52, fur.r) * smoothstep(2.0, 7.0, y);
    float lash = 1.0 - smoothstep(1.0, 3.4, abs(y - upper));
    vec3 eye = mix(fur, lid, cover);
    eye = mix(eye, vec3(0.14, 0.065, 0.055), lash);
    return mix(fur, eye, mask * smoothstep(0.0, 0.25, blink));
}

vec4 puppy(vec2 p) {
    // The rib cage lifts and expands slightly. The resting head follows
    // just a little, with the chin, paws and cushion anchored in place.
    float body = smoothstep(510.0, 660.0, p.x) *
                 (1.0 - smoothstep(690.0, 890.0, p.x));
    float head = smoothstep(170.0, 340.0, p.x) *
                 (1.0 - smoothstep(460.0, 650.0, p.x));
    float top = smoothstep(1020.0, 1060.0, p.y);
    body *= top * (1.0 - smoothstep(1160.0, 1320.0, p.y));
    head *= top * (1.0 - smoothstep(1190.0, 1300.0, p.y));
    if (head + body <= 0.0 && reaction <= 0.0) return vec4(0.0);
    p.y += breath * (5.8 * body + 1.7 * head);
    p.x -= breath * body * (p.x - 640.0) * 0.012;
    vec3 color = coat(p);
    if (blink > 0.0) {
        // While waiting for a slow connection the eyes are higher up.
        color = eyelid(p, mix(vec2(376.0, 1246.0), vec2(375.0, 1215.0), reaction), color);
        color = eyelid(p, mix(vec2(486.0, 1219.0), vec2(481.0, 1189.0), reaction), color);
    }
    return vec4(color, 1.0);
}

void main() {
    vec2 p = FlutterFragCoord().xy;
    fragColor = p.y < 1000.0 ? planet(p) : puppy(p);
}
