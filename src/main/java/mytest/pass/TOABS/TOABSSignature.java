package mytest.pass.TOABS;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.Map;


public class TOABSSignature  implements CipherParameters,Serializable {
    private transient Element sigma_0;
    byte[] sigma_0Byte;
    private transient Element sigma_n;
    byte[] sigma_nByte;
    private transient Map<String, Element> sigma_i;
    byte[][] sigma_iByte;

    private transient Element theTa;

    public Element getSigma_0() {
        return sigma_0;
    }

    public Element getSigma_n() {
        return sigma_n;
    }

    public Map<String, Element> getSigma_i() {
        return sigma_i;
    }

    public Element getTheTa() {
        return theTa;
    }

    public void setTheTa(Element theTa) {
        this.theTa = theTa;
    }

    public void setSigma_0(Element sigma_0){
        this.sigma_0 =sigma_0;
        this.sigma_0Byte = this.sigma_0.toBytes();
    }
    public void setSigma_n(Element sigma_n){
        this.sigma_n =sigma_n;
        this.sigma_nByte = this.sigma_n.toBytes();
    }
    public void setSigma_i(Map<String, Element> sigma_i){
        this.sigma_i =sigma_i;
        this.sigma_iByte = new byte[this.sigma_i.size()][];
        int i=0;
        for (String attr: this.sigma_i.keySet()){
            this.sigma_iByte[i++] = this.sigma_i.get(attr).toBytes();
        }
    }
}
