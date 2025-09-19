package p3s.parameters;

import p3s.CSEnc.CipherText_CS;
import p3s.nizk.P3SProof;
import p3s.pch.parameters.HashResult_PCH;
import p3s.sps.SPSSignature;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class Signature_P3S implements Serializable {
    HashResult_PCH hashResult_pch;
    List<Integer> A;
    SPSSignature sigma_m;
    String policy;
    CipherText_CS c;
    P3SProof pi;
    transient byte[] msg;
    transient List<byte[]> msgList;
    transient Map<Integer, byte[]> msg_unchangeable;

    public Signature_P3S(HashResult_PCH hashResult_pch, List<Integer> a, SPSSignature sigma_m, String policy,CipherText_CS c, P3SProof pi) {
        this.hashResult_pch = hashResult_pch;
        A = a;
        this.sigma_m = sigma_m;
        this.policy = policy;
        this.c = c;
        this.pi = pi;
    }

    public Map<Integer, byte[]> getMsg_unchangeable() {
        return msg_unchangeable;
    }

    public void setMsg_unchangeable(Map<Integer, byte[]> msg_unchangeable) {
        this.msg_unchangeable = msg_unchangeable;
    }

    public byte[] getMsg() {
        return msg;
    }

    public void setMsg(byte[] msg) {
        this.msg = msg;
    }

    public List<byte[]> getMsgList() {
        return msgList;
    }

    public void setMsgList(List<byte[]> msgList) {
        this.msgList = msgList;
    }

    public HashResult_PCH getHashResult_pch() {
        return hashResult_pch;
    }

    public List<Integer> getA() {
        return A;
    }

    public SPSSignature getSigma_m() {
        return sigma_m;
    }

    public String getPolicy() {
        return policy;
    }

    public P3SProof getPi() {
        return pi;
    }

    public CipherText_CS getC() {
        return c;
    }
}
