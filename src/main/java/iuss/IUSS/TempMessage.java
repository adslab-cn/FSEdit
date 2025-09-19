package iuss.IUSS;

import basic.EQS.EQSPublicKey;
import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.List;


public class TempMessage implements CipherParameters,Serializable {
    private EQSPublicKey signerEQSpk;//签名者公钥
    private transient Element signerVRSpk;
    byte[] signerVRSpkByte;
    private transient Element sanitizerPKEpk;//净化器公钥
    byte[] sanitizerPKEpkByte;
    private transient Element sanitizerVRSpk;
    byte[] sanitizerVRSpkByte;
    private transient List<byte[]> message;
    byte[][] messageByte;
    private EIUSSSignature eiussSignature;

    public EQSPublicKey getSignerEQSpk() {
        return signerEQSpk;
    }

    public void setSignerEQSpk(EQSPublicKey signerEQSpk) {
        this.signerEQSpk = signerEQSpk;
    }

    public Element getSignerVRSpk() {
        return signerVRSpk;
    }

    public Element getSanitizerPKEpk() {
        return sanitizerPKEpk;
    }

    public Element getSanitizerVRSpk() {
        return sanitizerVRSpk;
    }

    public List<byte[]> getMessage() {
        return message;
    }

    public EIUSSSignature getEiussSignature() {
        return eiussSignature;
    }

    public void setEiussSignature(EIUSSSignature eiussSignature) {
        this.eiussSignature = eiussSignature;
    }

    public void setSignerVRSpk(Element signerVRSpk){
        this.signerVRSpk =signerVRSpk;
        this.signerVRSpkByte = this.signerVRSpk .toBytes();
    }
    public void setSanitizerPKEpk(Element sanitizerPKEpk){
        this.sanitizerPKEpk =sanitizerPKEpk;
        this.sanitizerPKEpkByte = this.sanitizerPKEpk .toBytes();
    }
    public void setSanitizerVRSpk(Element sanitizerVRSpk){
        this.sanitizerVRSpk =sanitizerVRSpk;
        this.sanitizerVRSpkByte = this.sanitizerVRSpk .toBytes();
    }
    public void setMessage(List<byte[]> message){
        this.message =message;
        this.messageByte = new byte[this.message.size()][];
        for(int i=0;i<this.message.size();i++){
            this.messageByte[i] = this.message.get(i);
        }
    }
}
