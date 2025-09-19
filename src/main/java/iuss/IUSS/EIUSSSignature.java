package iuss.IUSS;

import basic.EQS.EQSSignature;
import iuss.vrs.PKECipherText;
import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;


public class EIUSSSignature implements Serializable {
    private  EQSSignature u;
    private  EQSSignature n;
    private transient List<Element> sigma_i;
    byte[][] sigma_iByte;
    private transient ArrayList<Element> Xi;//EQS加密消息
    byte[][] XiByte;
    private transient ArrayList<Element> Yi;
    byte[][] YiByte;
    private PKECipherText cipherPKE;//pke加密得到的密文
    private transient List<Element> zeta_i;

    private transient List<byte[]> message;

    public EQSSignature getU() {
        return u;
    }

    public void setU(EQSSignature u) {
        this.u = u;
    }

    public EQSSignature getN() {
        return n;
    }

    public List<Element> getSigma_i() {
        return sigma_i;
    }

    public ArrayList<Element> getXi() {
        return Xi;
    }

    public ArrayList<Element> getYi() {
        return Yi;
    }

    public PKECipherText getCipherPKE() {
        return cipherPKE;
    }

    public void setCipherPKE(PKECipherText cipherPKE) {
        this.cipherPKE = cipherPKE;
    }

    public List<Element> getZeta_i() {
        return zeta_i;
    }

    public void setZeta_i(List<Element> zeta_i) {
        this.zeta_i = zeta_i;
    }

    public List<byte[]> getMessage() {
        return message;
    }

    public void setMessage(List<byte[]> message) {
        this.message = message;
    }

    public void setN(EQSSignature n){
        this.n = n;
    }
    public void setSigma_i(List<Element> sigma_i){
        this.sigma_i =sigma_i;
        this.sigma_iByte = new byte[this.sigma_i.size()][];
        for(int i=0;i<this.sigma_i.size();i++){
            sigma_iByte[i] = this.sigma_i.get(i).toBytes();
        }
    }
    public void setXi(ArrayList<Element> Xi){
        this.Xi =Xi;
        this.XiByte = new byte[this.Xi.size()][];
        for(int i=0;i<this.Xi.size();i++){
            XiByte[i] = this.Xi.get(i).toBytes();
        }
    }
    public void setYi(ArrayList<Element> Yi){
        this.Yi =Yi;
        this.YiByte = new byte[this.Yi.size()][];
        for(int i=0;i<this.Yi.size();i++){
            YiByte[i] = this.Yi.get(i).toBytes();
        }
    }

}
