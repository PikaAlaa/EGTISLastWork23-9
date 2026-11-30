// Minimal Motion-JPEG AVI writer (RIFF AVI 1.0 with an idx1 index), so the demo recorder needs no ffmpeg.
// Frames are JPEG buffers written at a constant frame rate; VLC, Windows Media Player and browsers'
// download viewers play the result.
import { closeSync, openSync, writeSync } from 'node:fs';

const fourcc = (s) => Buffer.from(s, 'ascii');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };

export class MjpegAvi {
  constructor(path, { width, height, fps }) {
    Object.assign(this, { path, width, height, fps });
    this.fd = openSync(path, 'w');
    this.index = [];
    this.maxFrame = 0;
    this.position = 0;
    this.header = this.buildHeader(0, 0);
    this.write(this.header);                       // rewritten with the real sizes in close()
    this.moviListStart = this.position;            // offset of the 'LIST' of movi
    this.write(Buffer.concat([fourcc('LIST'), u32(0), fourcc('movi')]));
    this.moviFourcc = this.moviListStart + 8;
  }
  write(buf, at) {
    if (at === undefined) { writeSync(this.fd, buf, 0, buf.length, this.position); this.position += buf.length; }
    else writeSync(this.fd, buf, 0, buf.length, at);
  }
  buildHeader(frames, moviSize) {
    const { width: w, height: h, fps } = this;
    const avih = Buffer.alloc(56);
    avih.writeUInt32LE(Math.round(1e6 / fps), 0);
    avih.writeUInt32LE(this.maxFrame * fps, 4);
    avih.writeUInt32LE(0x10, 12);                  // AVIF_HASINDEX
    avih.writeUInt32LE(frames, 16);
    avih.writeUInt32LE(1, 24);                     // streams
    avih.writeUInt32LE(this.maxFrame, 28);
    avih.writeUInt32LE(w, 32);
    avih.writeUInt32LE(h, 36);
    const strh = Buffer.alloc(56);
    fourcc('vids').copy(strh, 0);
    fourcc('MJPG').copy(strh, 4);
    strh.writeUInt32LE(1, 20);                     // scale
    strh.writeUInt32LE(fps, 24);                   // rate
    strh.writeUInt32LE(frames, 32);                // length
    strh.writeUInt32LE(this.maxFrame, 36);
    strh.writeInt32LE(-1, 40);                     // quality
    strh.writeInt16LE(w, 52);
    strh.writeInt16LE(h, 54);
    const strf = Buffer.alloc(40);
    strf.writeUInt32LE(40, 0);
    strf.writeInt32LE(w, 4);
    strf.writeInt32LE(h, 8);
    strf.writeUInt16LE(1, 12);
    strf.writeUInt16LE(24, 14);
    fourcc('MJPG').copy(strf, 16);
    strf.writeUInt32LE(w * h * 3, 20);
    const chunk = (id, data) => Buffer.concat([fourcc(id), u32(data.length), data]);
    const list = (type, ...parts) => { const body = Buffer.concat([fourcc(type), ...parts]); return Buffer.concat([fourcc('LIST'), u32(body.length), body]); };
    const hdrl = list('hdrl', chunk('avih', avih), list('strl', chunk('strh', strh), chunk('strf', strf)));
    const riffSize = 4 + hdrl.length + 8 + moviSize + (frames ? 8 + 16 * frames : 0);
    return Buffer.concat([fourcc('RIFF'), u32(riffSize), fourcc('AVI '), hdrl]);
  }
  addFrame(jpeg) {
    const offset = this.position - this.moviFourcc;
    const pad = jpeg.length % 2 ? Buffer.alloc(1) : Buffer.alloc(0);
    this.write(Buffer.concat([fourcc('00dc'), u32(jpeg.length), jpeg, pad]));
    this.index.push([offset, jpeg.length]);
    this.maxFrame = Math.max(this.maxFrame, jpeg.length);
  }
  close() {
    const moviSize = this.position - this.moviListStart - 8;
    const idx = Buffer.alloc(16 * this.index.length);
    this.index.forEach(([offset, size], i) => {
      fourcc('00dc').copy(idx, i * 16);
      idx.writeUInt32LE(0x10, i * 16 + 4);         // AVIIF_KEYFRAME
      idx.writeUInt32LE(offset, i * 16 + 8);
      idx.writeUInt32LE(size, i * 16 + 12);
    });
    this.write(Buffer.concat([fourcc('idx1'), u32(idx.length), idx]));
    this.write(this.buildHeader(this.index.length, moviSize), 0);
    this.write(u32(moviSize), this.moviListStart + 4);
    closeSync(this.fd);
    return { frames: this.index.length, seconds: this.index.length / this.fps };
  }
}
