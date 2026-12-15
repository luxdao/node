// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package wire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/sha3"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/mesh/kem"
	"github.com/luxfi/node/mesh/peer"
)

type wireV2VectorFile struct {
	SchemaVersion   string               `json:"schemaVersion"`
	Spec            string               `json:"spec"`
	Constants       wireV2Constants      `json:"constants"`
	ChainIDHex      string               `json:"chainIdHex"`
	OtherChainIDHex string               `json:"otherChainIdHex"`
	Greeting        greetingVector       `json:"greeting"`
	Ask             askVector            `json:"ask"`
	Answer          answerVector         `json:"answer"`
	Tx              txVector             `json:"tx"`
	Proposal        proposalVector       `json:"proposal"`
	Vote            voteVector           `json:"vote"`
	AEAD            aeadVector           `json:"aead"`
	PQKeySchedule   pqKeyScheduleVector  `json:"pqKeySchedule"`
}

type wireV2Constants struct {
	WireVersion        uint16 `json:"wireVersion"`
	MsgAsk             uint8  `json:"msgAsk"`
	MsgAnswer          uint8  `json:"msgAnswer"`
	MsgTx              uint8  `json:"msgTx"`
	MsgProposal        uint8  `json:"msgProposal"`
	MsgVote            uint8  `json:"msgVote"`
	MsgGreeting        uint8  `json:"msgGreeting"`
	BlockMax           uint32 `json:"blockMax"`
	ProposalHead       int    `json:"proposalHead"`
	LinkMax            uint32 `json:"linkMax"`
	SealedLinkMax      uint32 `json:"sealedLinkMax"`
	TxMax              uint32 `json:"txMax"`
	BatchMax           uint32 `json:"batchMax"`
	VotePayloadLen     int    `json:"votePayloadLen"`
	GreetingLen        int    `json:"greetingLen"`
	FlagAEADSealed     uint32 `json:"flagAeadSealed"`
	FlagSignedProposal uint32 `json:"flagSignedProposal"`
	FlagLP0117Vote     uint32 `json:"flagLp0117Vote"`
}

type greetingVector struct {
	WireVersion   uint16 `json:"wireVersion"`
	Flags         uint32 `json:"flags"`
	ChainIDHex    string `json:"chainIdHex"`
	MaxFrame      uint32 `json:"maxFrame"`
	NodeIDHex     string `json:"nodeIdHex"`
	PayloadHex    string `json:"payloadHex"`
	FrameHex      string `json:"frameHex"`
	FrameSHA3_256 string `json:"frameSha3_256"`
}

type askVector struct {
	From          uint64 `json:"from"`
	Count         uint32 `json:"count"`
	PayloadHex    string `json:"payloadHex"`
	FrameHex      string `json:"frameHex"`
	FrameSHA3_256 string `json:"frameSha3_256"`
}

type answerRecordVector struct {
	BlockHex string `json:"blockHex"`
	CertHex  string `json:"certHex"`
}

type answerVector struct {
	From          uint64               `json:"from"`
	Tip           uint64               `json:"tip"`
	Records       []answerRecordVector `json:"records"`
	PayloadHex    string               `json:"payloadHex"`
	FrameHex      string               `json:"frameHex"`
	FrameSHA3_256 string               `json:"frameSha3_256"`
}

type txVector struct {
	TxHex         string `json:"txHex"`
	FrameHex      string `json:"frameHex"`
	FrameSHA3_256 string `json:"frameSha3_256"`
}

type proposalVector struct {
	Height        uint64 `json:"height"`
	Slot          uint64 `json:"slot"`
	SignatureHex  string `json:"signatureHex"`
	BlockHex      string `json:"blockHex"`
	PayloadHex    string `json:"payloadHex"`
	FrameHex      string `json:"frameHex"`
	FrameSHA3_256 string `json:"frameSha3_256"`
}

type voteVector struct {
	SignedMessageHex string `json:"signedMessageHex"`
	NodeIDHex        string `json:"nodeIdHex"`
	SignatureHex     string `json:"signatureHex"`
	PayloadHex       string `json:"payloadHex"`
	FrameHex         string `json:"frameHex"`
	FrameSHA3_256    string `json:"frameSha3_256"`
}

type aeadFrameVector struct {
	Direction      string `json:"direction"`
	Seq            uint64 `json:"seq"`
	MsgType        uint8  `json:"msgType"`
	PlaintextHex   string `json:"plaintextHex"`
	CiphertextHex  string `json:"ciphertextHex"`
	SealedFrameHex string `json:"sealedFrameHex"`
}

type aeadVector struct {
	AEADKeyHex string            `json:"aeadKeyHex"`
	ChainIDHex string            `json:"chainIdHex"`
	I2RKeyHex  string            `json:"i2rKeyHex"`
	R2IKeyHex  string            `json:"r2iKeyHex"`
	Frames     []aeadFrameVector `json:"frames"`
}

type pqKeyScheduleVector struct {
	Scheme            uint8  `json:"scheme"`
	SharedSecretHex   string `json:"sharedSecretHex"`
	TranscriptHex     string `json:"transcriptHex"`
	TranscriptHashHex string `json:"transcriptHashHex"`
	AEADKeyHex        string `json:"aeadKeyHex"`
}

func sha3Hex(b []byte) string {
	sum := sha3.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func buildCanonicalVectors(t *testing.T) wireV2VectorFile {
	t.Helper()
	// HIP-1484 hanzo-mainnet and lux-mainnet p2pHandshakeDigest values.
	hanzoChainBytes := mustHex(t, "f3dd044b6940a9719036e03987207d9a245995cf2a0f22e8acce4c485f483fa1")
	luxChainBytes := mustHex(t, "59eda0b9e5ddbb8ccdb4ef87a678d909f5237b1e5290213eecef759237ff0cd4")
	var chainID, otherChainID [ChainIDLen]byte
	copy(chainID[:], hanzoChainBytes)
	copy(otherChainID[:], luxChainBytes)

	var nodeID [NodeIDLen]byte
	for i := range nodeID {
		nodeID[i] = byte(0x10 + i)
	}

	// 1. Greeting
	g := Greeting{
		WireVersion: WireVersionV2,
		Flags:       FlagAEADSealed | FlagSignedProposal | FlagLP0117Vote,
		ChainID:     chainID,
		MaxFrame:    LinkMax,
		NodeID:      nodeID,
	}
	gPayload, err := g.Encode()
	require.NoError(t, err)
	gFrame, err := EncodeFrame(MsgGreeting, gPayload)
	require.NoError(t, err)

	// 2. Ask
	ask := Ask{From: 1000001, Count: 32}
	askPayload, err := ask.Encode()
	require.NoError(t, err)
	askFrame, err := EncodeFrame(MsgAsk, askPayload)
	require.NoError(t, err)

	// 3. Answer
	ans := Answer{
		From: 1000001,
		Tip:  1000500,
		Records: []Record{
			{Block: []byte{0xf8, 0x04, 0x01, 0x02, 0x03, 0x04}, Cert: []byte{0x02, 0x01, 0xaa, 0xbb}},
			{Block: []byte{0xf8, 0x03, 0x05, 0x06, 0x07}, Cert: []byte{0x02, 0x01, 0xcc, 0xdd, 0xee}},
		},
	}
	ansPayload, err := ans.Encode()
	require.NoError(t, err)
	ansFrame, err := EncodeFrame(MsgAnswer, ansPayload)
	require.NoError(t, err)

	// 4. Tx
	txRaw := []byte{0x02, 0xf8, 0x0a, 0x82, 0x90, 0x63, 0x80, 0x84, 0x3b, 0x9a, 0xca, 0x00, 0x82, 0x52, 0x08}
	require.NoError(t, ValidateTx(txRaw))
	txFrame, err := EncodeFrame(MsgTx, txRaw)
	require.NoError(t, err)

	// 5. Proposal
	var propSig [ProposalSigSize]byte
	for i := range propSig {
		propSig[i] = byte((i*7 + 0xAB) & 0xFF)
	}
	propBlock := []byte{0xf9, 0x01, 0x02, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe}
	prop := Proposal{
		Height:    500001,
		Slot:      42,
		Signature: propSig,
		Block:     propBlock,
	}
	propPayload, err := prop.Encode()
	require.NoError(t, err)
	propFrame, err := EncodeFrame(MsgProposal, propPayload)
	require.NoError(t, err)

	// 6. Vote (exact 226-byte LP-0117 LUX/chain/vote/v2 from HIP-1484 hanzo-mainnet vector)
	voteMsgBytes := mustHex(t, "4c55582f636861696e2f766f74652f763200000201f292c4106c3a86906fe9e237183863d6fd2022251f38fdff4ed6ac5891e0269e000000000007a12000000001efe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc6651a703c551bc42ded562f4944005fd1804ba047723b9200b2996cde8a82d27abfb1628983692867de2ab814accd07ed7aecb57624b90031f427ef2609969181cb8a7a4c03b3bc405399985fbc453ec669e1106adf31759a18b0853ce2a32ad0b3dfdf0c25ed725f9b4e1438dd35d5f4d853ffe7c33d63c8c18ae2a05acd51ff201")
	require.Len(t, voteMsgBytes, VoteMessageLen)
	var vote Vote
	copy(vote.SignedMessage[:], voteMsgBytes)
	vote.NodeID = nodeID
	for i := range vote.Signature {
		vote.Signature[i] = byte((i*3 + 0x33) & 0xFF)
	}
	votePayload, err := vote.Encode()
	require.NoError(t, err)
	voteFrame, err := EncodeFrame(MsgVote, votePayload)
	require.NoError(t, err)

	// 7. PQ Key Schedule (deterministic KEM shared secret + transcript -> AEADKey)
	var sharedSecret [32]byte
	for i := range sharedSecret {
		sharedSecret[i] = byte(0xA0 + i)
	}
	transcript := append([]byte("wire-v2-canonical-transcript-input:"), chainID[:]...)
	tHash := kem.HashTranscript(transcript)
	sess := &kem.KEMSession{
		SchemeID:       kem.KeyExchangeMLKEM768,
		SharedSecret:   sharedSecret,
		TranscriptHash: tHash,
	}
	aeadKey := sess.DeriveAEADKey()

	// 8. Directional AEAD sealing (2 frames i2r, 2 frames r2i)
	i2rKey, r2iKey := DeriveDirectionKeys(aeadKey, chainID)
	initSealer, err := NewSealer(aeadKey, chainID, true)
	require.NoError(t, err)
	respSealer, err := NewSealer(aeadKey, chainID, false)
	require.NoError(t, err)

	sealOne := func(dir string, sealer *Sealer, msgType uint8, pt []byte) aeadFrameVector {
		seq := sealer.SendSeq()
		ct, serr := sealer.Seal(msgType, pt)
		require.NoError(t, serr)
		sf, ferr := EncodeFrame(msgType, ct)
		require.NoError(t, ferr)
		return aeadFrameVector{
			Direction:      dir,
			Seq:            seq,
			MsgType:        msgType,
			PlaintextHex:   hex.EncodeToString(pt),
			CiphertextHex:  hex.EncodeToString(ct),
			SealedFrameHex: hex.EncodeToString(sf),
		}
	}

	aeadFrames := []aeadFrameVector{
		sealOne("i2r", initSealer, MsgAsk, askPayload),
		sealOne("i2r", initSealer, MsgTx, txRaw),
		sealOne("r2i", respSealer, MsgAnswer, ansPayload),
		sealOne("r2i", respSealer, MsgVote, votePayload),
	}

	return wireV2VectorFile{
		SchemaVersion: "2.0.0",
		Spec:          "LP-10602 / HIP-1484 wire_v2",
		Constants: wireV2Constants{
			WireVersion:        WireVersionV2,
			MsgAsk:             MsgAsk,
			MsgAnswer:          MsgAnswer,
			MsgTx:              MsgTx,
			MsgProposal:        MsgProposal,
			MsgVote:            MsgVote,
			MsgGreeting:        MsgGreeting,
			BlockMax:           BlockMax,
			ProposalHead:       ProposalHead,
			LinkMax:            LinkMax,
			SealedLinkMax:      SealedLinkMax,
			TxMax:              TxMax,
			BatchMax:           BatchMax,
			VotePayloadLen:     VotePayloadLen,
			GreetingLen:        GreetingLen,
			FlagAEADSealed:     FlagAEADSealed,
			FlagSignedProposal: FlagSignedProposal,
			FlagLP0117Vote:     FlagLP0117Vote,
		},
		ChainIDHex:      hex.EncodeToString(chainID[:]),
		OtherChainIDHex: hex.EncodeToString(otherChainID[:]),
		Greeting: greetingVector{
			WireVersion:   g.WireVersion,
			Flags:         g.Flags,
			ChainIDHex:    hex.EncodeToString(g.ChainID[:]),
			MaxFrame:      g.MaxFrame,
			NodeIDHex:     hex.EncodeToString(g.NodeID[:]),
			PayloadHex:    hex.EncodeToString(gPayload),
			FrameHex:      hex.EncodeToString(gFrame),
			FrameSHA3_256: sha3Hex(gFrame),
		},
		Ask: askVector{
			From:          ask.From,
			Count:         ask.Count,
			PayloadHex:    hex.EncodeToString(askPayload),
			FrameHex:      hex.EncodeToString(askFrame),
			FrameSHA3_256: sha3Hex(askFrame),
		},
		Answer: answerVector{
			From: ans.From,
			Tip:  ans.Tip,
			Records: []answerRecordVector{
				{BlockHex: hex.EncodeToString(ans.Records[0].Block), CertHex: hex.EncodeToString(ans.Records[0].Cert)},
				{BlockHex: hex.EncodeToString(ans.Records[1].Block), CertHex: hex.EncodeToString(ans.Records[1].Cert)},
			},
			PayloadHex:    hex.EncodeToString(ansPayload),
			FrameHex:      hex.EncodeToString(ansFrame),
			FrameSHA3_256: sha3Hex(ansFrame),
		},
		Tx: txVector{
			TxHex:         hex.EncodeToString(txRaw),
			FrameHex:      hex.EncodeToString(txFrame),
			FrameSHA3_256: sha3Hex(txFrame),
		},
		Proposal: proposalVector{
			Height:        prop.Height,
			Slot:          prop.Slot,
			SignatureHex:  hex.EncodeToString(prop.Signature[:]),
			BlockHex:      hex.EncodeToString(prop.Block),
			PayloadHex:    hex.EncodeToString(propPayload),
			FrameHex:      hex.EncodeToString(propFrame),
			FrameSHA3_256: sha3Hex(propFrame),
		},
		Vote: voteVector{
			SignedMessageHex: hex.EncodeToString(vote.SignedMessage[:]),
			NodeIDHex:        hex.EncodeToString(vote.NodeID[:]),
			SignatureHex:     hex.EncodeToString(vote.Signature[:]),
			PayloadHex:       hex.EncodeToString(votePayload),
			FrameHex:         hex.EncodeToString(voteFrame),
			FrameSHA3_256:    sha3Hex(voteFrame),
		},
		AEAD: aeadVector{
			AEADKeyHex: hex.EncodeToString(aeadKey[:]),
			ChainIDHex: hex.EncodeToString(chainID[:]),
			I2RKeyHex:  hex.EncodeToString(i2rKey[:]),
			R2IKeyHex:  hex.EncodeToString(r2iKey[:]),
			Frames:     aeadFrames,
		},
		PQKeySchedule: pqKeyScheduleVector{
			Scheme:            uint8(kem.KeyExchangeMLKEM768),
			SharedSecretHex:   hex.EncodeToString(sharedSecret[:]),
			TranscriptHex:     hex.EncodeToString(transcript),
			TranscriptHashHex: hex.EncodeToString(tHash[:]),
			AEADKeyHex:        hex.EncodeToString(aeadKey[:]),
		},
	}
}

func TestWireV2NormativeVectors(t *testing.T) {
	vecPath := filepath.Join("testdata", "wire-v2-vectors.json")
	if os.Getenv("GEN_WIRE_V2_VECTORS") == "1" {
		v := buildCanonicalVectors(t)
		raw, err := json.MarshalIndent(v, "", "  ")
		require.NoError(t, err)
		raw = append(raw, '\n')
		require.NoError(t, os.MkdirAll(filepath.Dir(vecPath), 0o755))
		require.NoError(t, os.WriteFile(vecPath, raw, 0o644))
	}

	raw, err := os.ReadFile(vecPath)
	require.NoError(t, err, "testdata/wire-v2-vectors.json must exist")
	var v wireV2VectorFile
	require.NoError(t, json.Unmarshal(raw, &v))

	// Constants parity
	require.Equal(t, WireVersionV2, v.Constants.WireVersion)
	require.Equal(t, MsgAsk, v.Constants.MsgAsk)
	require.Equal(t, MsgAnswer, v.Constants.MsgAnswer)
	require.Equal(t, MsgTx, v.Constants.MsgTx)
	require.Equal(t, MsgProposal, v.Constants.MsgProposal)
	require.Equal(t, MsgVote, v.Constants.MsgVote)
	require.Equal(t, MsgGreeting, v.Constants.MsgGreeting)
	require.Equal(t, LinkMax, v.Constants.LinkMax)
	require.Equal(t, SealedLinkMax, v.Constants.SealedLinkMax)

	// 1. Greeting encode/decode
	gFrameWant := mustHex(t, v.Greeting.FrameHex)
	gType, gPayload, err := DecodeFrame(gFrameWant, GreetingLen)
	require.NoError(t, err)
	require.Equal(t, MsgGreeting, gType)
	require.Equal(t, v.Greeting.PayloadHex, hex.EncodeToString(gPayload))
	gDecoded, err := DecodeGreeting(gPayload)
	require.NoError(t, err)
	gReenc, err := gDecoded.Encode()
	require.NoError(t, err)
	require.Equal(t, gPayload, gReenc)
	require.Equal(t, v.Greeting.FrameSHA3_256, sha3Hex(gFrameWant))

	// 2. Ask encode/decode
	askFrameWant := mustHex(t, v.Ask.FrameHex)
	askType, askPayload, err := DecodeFrame(askFrameWant, AskLen)
	require.NoError(t, err)
	require.Equal(t, MsgAsk, askType)
	askDec, err := DecodeAsk(askPayload)
	require.NoError(t, err)
	require.Equal(t, v.Ask.From, askDec.From)
	require.Equal(t, v.Ask.Count, askDec.Count)
	askReenc, err := askDec.Encode()
	require.NoError(t, err)
	require.Equal(t, askPayload, askReenc)
	require.Equal(t, v.Ask.FrameSHA3_256, sha3Hex(askFrameWant))

	// 3. Answer encode/decode
	ansFrameWant := mustHex(t, v.Answer.FrameHex)
	ansType, ansPayload, err := DecodeFrame(ansFrameWant, LinkMax)
	require.NoError(t, err)
	require.Equal(t, MsgAnswer, ansType)
	require.True(t, IsResponse(ansType))
	require.Equal(t, MsgAsk, StripFlags(ansType))
	ansDec, err := DecodeAnswer(ansPayload, BatchMax)
	require.NoError(t, err)
	require.Equal(t, v.Answer.From, ansDec.From)
	require.Equal(t, v.Answer.Tip, ansDec.Tip)
	require.Len(t, ansDec.Records, len(v.Answer.Records))
	ansReenc, err := ansDec.Encode()
	require.NoError(t, err)
	require.Equal(t, ansPayload, ansReenc)
	require.Equal(t, v.Answer.FrameSHA3_256, sha3Hex(ansFrameWant))

	// 4. Tx encode/decode
	txFrameWant := mustHex(t, v.Tx.FrameHex)
	txType, txPayload, err := DecodeFrame(txFrameWant, TxMax)
	require.NoError(t, err)
	require.Equal(t, MsgTx, txType)
	require.NoError(t, ValidateTx(txPayload))
	require.Equal(t, v.Tx.TxHex, hex.EncodeToString(txPayload))
	require.Equal(t, v.Tx.FrameSHA3_256, sha3Hex(txFrameWant))

	// 5. Proposal encode/decode
	propFrameWant := mustHex(t, v.Proposal.FrameHex)
	propType, propPayload, err := DecodeFrame(propFrameWant, LinkMax)
	require.NoError(t, err)
	require.Equal(t, MsgProposal, propType)
	propDec, err := DecodeProposal(propPayload)
	require.NoError(t, err)
	require.Equal(t, v.Proposal.Height, propDec.Height)
	require.Equal(t, v.Proposal.Slot, propDec.Slot)
	require.Equal(t, v.Proposal.BlockHex, hex.EncodeToString(propDec.Block))
	propReenc, err := propDec.Encode()
	require.NoError(t, err)
	require.Equal(t, propPayload, propReenc)
	require.Equal(t, v.Proposal.FrameSHA3_256, sha3Hex(propFrameWant))

	// 6. Vote encode/decode
	voteFrameWant := mustHex(t, v.Vote.FrameHex)
	voteType, votePayload, err := DecodeFrame(voteFrameWant, VotePayloadLen)
	require.NoError(t, err)
	require.Equal(t, MsgVote, voteType)
	voteDec, err := DecodeVote(votePayload)
	require.NoError(t, err)
	require.Equal(t, v.Vote.SignedMessageHex, hex.EncodeToString(voteDec.SignedMessage[:]))
	require.Equal(t, v.Vote.NodeIDHex, hex.EncodeToString(voteDec.NodeID[:]))
	require.Equal(t, v.Vote.SignatureHex, hex.EncodeToString(voteDec.Signature[:]))
	voteReenc, err := voteDec.Encode()
	require.NoError(t, err)
	require.Equal(t, votePayload, voteReenc)
	require.Equal(t, v.Vote.FrameSHA3_256, sha3Hex(voteFrameWant))

	// 7. PQ Key Schedule verification
	var ss [32]byte
	copy(ss[:], mustHex(t, v.PQKeySchedule.SharedSecretHex))
	th := kem.HashTranscript(mustHex(t, v.PQKeySchedule.TranscriptHex))
	require.Equal(t, v.PQKeySchedule.TranscriptHashHex, hex.EncodeToString(th[:]))
	sess := &kem.KEMSession{
		SchemeID:       kem.KeyExchangeID(v.PQKeySchedule.Scheme),
		SharedSecret:   ss,
		TranscriptHash: th,
	}
	ak := sess.DeriveAEADKey()
	require.Equal(t, v.PQKeySchedule.AEADKeyHex, hex.EncodeToString(ak[:]))

	// 8. Directional AEAD key derivation + seal/open parity
	var aeadKey, chainID [32]byte
	copy(aeadKey[:], mustHex(t, v.AEAD.AEADKeyHex))
	copy(chainID[:], mustHex(t, v.AEAD.ChainIDHex))
	i2r, r2i := DeriveDirectionKeys(aeadKey, chainID)
	require.Equal(t, v.AEAD.I2RKeyHex, hex.EncodeToString(i2r[:]))
	require.Equal(t, v.AEAD.R2IKeyHex, hex.EncodeToString(r2i[:]))

	initS, err := NewSealer(aeadKey, chainID, true)
	require.NoError(t, err)
	respS, err := NewSealer(aeadKey, chainID, false)
	require.NoError(t, err)

	for _, f := range v.AEAD.Frames {
		pt := mustHex(t, f.PlaintextHex)
		wantCT := mustHex(t, f.CiphertextHex)
		wantFrame := mustHex(t, f.SealedFrameHex)

		var sender, receiver *Sealer
		if f.Direction == "i2r" {
			sender, receiver = initS, respS
		} else {
			sender, receiver = respS, initS
		}
		require.Equal(t, f.Seq, sender.SendSeq())
		require.Equal(t, f.Seq, receiver.RecvSeq())

		gotCT, err := sender.Seal(f.MsgType, pt)
		require.NoError(t, err)
		require.Equal(t, wantCT, gotCT)

		gotFrame, err := EncodeFrame(f.MsgType, gotCT)
		require.NoError(t, err)
		require.Equal(t, wantFrame, gotFrame)

		// Open from stream via ReadSealedFrame
		gotType, gotPT, err := receiver.ReadSealedFrame(bytes.NewReader(wantFrame), LinkMax)
		require.NoError(t, err)
		require.Equal(t, f.MsgType, gotType)
		require.Equal(t, pt, gotPT)
	}
}

func TestWireV2RejectsMalformedOversizedAndWrongChain(t *testing.T) {
	var chainA, chainB [ChainIDLen]byte
	chainA[0] = 0xAA
	chainB[0] = 0xBB
	var nodeA, nodeB [NodeIDLen]byte
	nodeA[0] = 0x01
	nodeB[0] = 0x02

	// 1. Oversized ZAP frame rejected BEFORE allocation
	var oversizedHdr [ZAPHeaderSize]byte
	oversizedHdr[0] = 0x00
	oversizedHdr[1] = 0x20
	oversizedHdr[2] = 0x0D
	oversizedHdr[3] = 0x00 // > LinkMax
	oversizedHdr[4] = MsgProposal
	_, _, err := ReadFrame(bytes.NewReader(oversizedHdr[:]), LinkMax)
	require.ErrorIs(t, err, ErrFrameTooLarge)

	// 2. Wrong ChainID rejected on Greeting negotiation
	gA := Greeting{WireVersion: WireVersionV2, Flags: FlagAEADSealed, ChainID: chainA, MaxFrame: LinkMax, NodeID: nodeA}
	gB := Greeting{WireVersion: WireVersionV2, Flags: FlagAEADSealed, ChainID: chainB, MaxFrame: LinkMax, NodeID: nodeB}
	_, err = Negotiate(gA, gB, true)
	require.ErrorIs(t, err, ErrChainMismatch)

	// 3. Reflected NodeID rejected
	gSelf := gA
	_, err = Negotiate(gA, gSelf, true)
	require.ErrorIs(t, err, ErrReflectedPeer)

	// 4. Required AEAD rejected when remote omits FlagAEADSealed
	gNoAEAD := Greeting{WireVersion: WireVersionV2, Flags: FlagSignedProposal, ChainID: chainA, MaxFrame: LinkMax, NodeID: nodeB}
	_, err = Negotiate(gA, gNoAEAD, true)
	require.ErrorIs(t, err, ErrAEADRequired)

	// 5. Unknown greeting flags rejected
	badGBytes, err := gA.Encode()
	require.NoError(t, err)
	badGBytes[6] = 0x80
	_, err = DecodeGreeting(badGBytes)
	require.ErrorIs(t, err, ErrUnknownFlags)

	// 6. Legacy bare RLP block (first byte 0xc0) rejected under MsgProposal
	bareRLP := make([]byte, ProposalHead+16)
	bareRLP[0] = 0xc0
	_, err = DecodeProposal(bareRLP)
	require.ErrorIs(t, err, ErrBadProposal)

	// 7. Invalid Ask rejected (count=0, count>BatchMax, from=MaxUint64, wrong len)
	_, err = DecodeAsk([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0})
	require.ErrorIs(t, err, ErrBadAsk)
	_, err = DecodeAsk([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 65})
	require.ErrorIs(t, err, ErrBadAsk)
	_, err = DecodeAsk([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1})
	require.ErrorIs(t, err, ErrBadAsk)
	_, err = DecodeAsk([]byte{0, 1, 2, 3})
	require.ErrorIs(t, err, ErrBadAsk)

	// 8. Oversized Tx and empty Tx rejected
	require.ErrorIs(t, ValidateTx(nil), ErrBadTx)
	require.ErrorIs(t, ValidateTx(make([]byte, TxMax+1)), ErrBadTx)

	// 9. Malformed Vote rejected (bad prefix, accept=2, trailing byte)
	var v Vote
	copy(v.SignedMessage[:], VoteDomainPrefix)
	v.NodeID = nodeA
	v.SignedMessage[VoteMessageLen-1] = 1
	goodVote, err := v.Encode()
	require.NoError(t, err)
	_, err = DecodeVote(append(goodVote, 0x00))
	require.ErrorIs(t, err, ErrTrailingBytes)

	badPrefix := append([]byte(nil), goodVote...)
	badPrefix[4] = 'X'
	_, err = DecodeVote(badPrefix)
	require.ErrorIs(t, err, ErrBadVote)

	badAccept := append([]byte(nil), goodVote...)
	badAccept[4+VoteMessageLen-1] = 2
	_, err = DecodeVote(badAccept)
	require.ErrorIs(t, err, ErrBadVote)

	// 10. AEAD tamper rejection (wrong msgType AAD, wrong chainID, bit flip, reflection)
	var key [32]byte
	key[0] = 0x42
	sInit, err := NewSealer(key, chainA, true)
	require.NoError(t, err)
	sResp, err := NewSealer(key, chainA, false)
	require.NoError(t, err)
	sWrongChain, err := NewSealer(key, chainB, false)
	require.NoError(t, err)

	ct, err := sInit.Seal(MsgTx, []byte("hello-tx"))
	require.NoError(t, err)
	// Wrong msgType (AAD mismatch) must fail AND not advance recvSeq
	_, err = sResp.Open(MsgVote, ct)
	require.ErrorIs(t, err, ErrDecryptFailed)
	require.Equal(t, uint64(0), sResp.RecvSeq())
	// Wrong chainID must fail
	_, err = sWrongChain.Open(MsgTx, ct)
	require.ErrorIs(t, err, ErrDecryptFailed)
	// Reflection back to initiator must fail
	_, err = sInit.Open(MsgTx, ct)
	require.ErrorIs(t, err, ErrDecryptFailed)
	// Bit flip must fail
	flipped := append([]byte(nil), ct...)
	flipped[0] ^= 0x01
	_, err = sResp.Open(MsgTx, flipped)
	require.ErrorIs(t, err, ErrDecryptFailed)
	// Valid open still succeeds because failed opens did not advance recvSeq
	pt, err := sResp.Open(MsgTx, ct)
	require.NoError(t, err)
	require.Equal(t, []byte("hello-tx"), pt)
	require.Equal(t, uint64(1), sResp.RecvSeq())
	// Replay of seq=0 frame now fails at seq=1
	_, err = sResp.Open(MsgTx, ct)
	require.ErrorIs(t, err, ErrDecryptFailed)
}

func makeBoundIdentity(t *testing.T) *peer.LocalIdentity {
	t.Helper()
	tmp, err := peer.NewLocalIdentity(ids.EmptyNodeID)
	require.NoError(t, err)
	pub := make([]byte, peer.IdentityPublicKeySize)
	tmp.Public.Pack((*[peer.IdentityPublicKeySize]byte)(pub))
	nid, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	require.NoError(t, err)
	tmp.NodeID = nid
	return tmp
}

func TestWireV2EndToEndSessionPQV2AndLegacyV1Negotiation(t *testing.T) {
	var chainID [ChainIDLen]byte
	copy(chainID[:], mustHex(t, "f3dd044b6940a9719036e03987207d9a245995cf2a0f22e8acce4c485f483fa1"))

	dialID := makeBoundIdentity(t)
	acceptID := makeBoundIdentity(t)

	for _, tc := range []struct {
		name           string
		initVer        uint8
		allowLegacyV1  bool
		channel        []byte
		requireAEAD    bool
	}{
		{
			name:          "canonical-pq-v2-with-channel-and-aead",
			initVer:       peer.ProtocolVersionV2,
			allowLegacyV1: false,
			channel:       []byte("tls-exporter-channel-binding-32b"),
			requireAEAD:   true,
		},
		{
			name:          "explicit-legacy-pq-v1-negotiation-with-aead",
			initVer:       peer.ProtocolVersionV1,
			allowLegacyV1: true,
			channel:       nil,
			requireAEAD:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			dialCfg := SessionConfig{
				Handshake: &peer.HandshakeConfig{
					Profile:            peer.ProfileStrictPQ,
					ChainID:            chainID,
					KEMScheme:          kem.KeyExchangeMLKEM768,
					ForbidClassicalKEM: true,
					AllowLegacyV1:      tc.allowLegacyV1,
					ProtocolVersion:    tc.initVer,
				},
				Local:       dialID,
				Channel:     tc.channel,
				RequireAEAD: tc.requireAEAD,
				Timeout:     10 * time.Second,
			}
			acceptCfg := SessionConfig{
				Handshake: &peer.HandshakeConfig{
					Profile:            peer.ProfileStrictPQ,
					ChainID:            chainID,
					KEMScheme:          kem.KeyExchangeMLKEM768,
					ForbidClassicalKEM: true,
					AllowLegacyV1:      tc.allowLegacyV1,
				},
				Local:       acceptID,
				Channel:     tc.channel,
				RequireAEAD: tc.requireAEAD,
				Timeout:     10 * time.Second,
			}

			type res struct {
				s   *Session
				err error
			}
			ch := make(chan res, 1)
			go func() {
				s, err := OpenSession(c2, acceptCfg, true)
				ch <- res{s, err}
			}()

			sDial, err := OpenSession(c1, dialCfg, false)
			require.NoError(t, err)
			r := <-ch
			require.NoError(t, r.err)
			sAccept := r.s

			require.Equal(t, sDial.AEADKey, sAccept.AEADKey)
			require.Equal(t, acceptID.NodeID, sDial.PeerNodeID)
			require.Equal(t, dialID.NodeID, sAccept.PeerNodeID)
			require.True(t, sDial.Negotiated.AEADEnabled())
			require.NotNil(t, sDial.Sealer)
			require.NotNil(t, sAccept.Sealer)

			// Round-trip an AEAD-sealed Ask + Answer across the live pipe.
			askBytes, err := (Ask{From: 42, Count: 8}).Encode()
			require.NoError(t, err)

			done := make(chan error, 1)
			go func() {
				mt, payload, rerr := sAccept.ReadMessage()
				if rerr != nil {
					done <- rerr
					return
				}
				if mt != MsgAsk {
					done <- ErrBadAsk
					return
				}
				a, derr := DecodeAsk(payload)
				if derr != nil || a.From != 42 || a.Count != 8 {
					done <- ErrBadAsk
					return
				}
				ans, eerr := (Answer{From: a.From, Tip: 100, Records: []Record{{Block: []byte{1, 2, 3}, Cert: []byte{4, 5}}}}).Encode()
				if eerr != nil {
					done <- eerr
					return
				}
				done <- sAccept.WriteMessage(MsgAnswer, ans)
			}()

			require.NoError(t, sDial.WriteMessage(MsgAsk, askBytes))
			mt, ansBytes, err := sDial.ReadMessage()
			require.NoError(t, err)
			require.NoError(t, <-done)
			require.Equal(t, MsgAnswer, mt)
			ans, err := DecodeAnswer(ansBytes, 8)
			require.NoError(t, err)
			require.Equal(t, uint64(42), ans.From)
			require.Equal(t, uint64(100), ans.Tip)
			require.Len(t, ans.Records, 1)
		})
	}
}
