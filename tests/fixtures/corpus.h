#ifndef MCP_RECOVERY_CORPUS_H
#define MCP_RECOVERY_CORPUS_H

#if defined(_MSC_VER) || defined(__WATCOMC__) || defined(__BORLANDC__) ||      \
    defined(__DMC__)
#define CORPUS_CC __cdecl
#else
#define CORPUS_CC
#endif
struct CorpusBits {
  unsigned short kind : 3;
  signed short delta : 5;
  unsigned short count : 8;
};
union CorpusCell {
  unsigned short word;
  unsigned char bytes[2];
};
struct CorpusInner {
  CorpusCell lane[2];
};
typedef int(CORPUS_CC *CorpusCallback)(const CorpusInner *, unsigned);
struct CorpusPacket {
  unsigned char version;
  CorpusBits flags;
  CorpusInner inner;
  CorpusCallback callback;
  short tail;
};

extern "C" int CORPUS_CC corpus_target(const CorpusInner *p, unsigned which) {
  return p->lane[which & 1].word;
}
extern "C" int CORPUS_CC corpus_read(const CorpusPacket *p, unsigned which) {
  return p->callback(&p->inner, which) + p->flags.delta + p->tail;
}
CorpusPacket corpus_packet = {
    9, {5, -3, 159}, {{{0x1234}, {0x5678}}}, corpus_target, -151};
struct CorpusIndex {
  char magic[16];
  unsigned char layout[16];
  CorpusPacket *packet;
  int(CORPUS_CC *reader)(const CorpusPacket *, unsigned);
  CorpusCallback target;
  const void *members[4];
};
CorpusIndex corpus_index = {"MCP-layout-v1!",
                            {sizeof(void *), sizeof(CorpusCallback),
                             sizeof(CorpusBits), sizeof(CorpusInner),
                             sizeof(CorpusPacket)},
                            &corpus_packet,
                            corpus_read,
                            corpus_target,
                            {&corpus_packet.flags, &corpus_packet.inner,
                             &corpus_packet.callback, &corpus_packet.tail}};
static int corpus_check() {
  volatile CorpusIndex *index = &corpus_index;
  return index->reader(index->packet, 1) == 0x5678 - 3 - 151 &&
         index->packet->flags.kind == 5 && index->packet->flags.count == 159;
}
#endif
