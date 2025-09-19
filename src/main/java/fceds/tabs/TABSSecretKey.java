package fceds.tabs;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.automorphicSignature.AUTPublicSecretKey;
import fceds.tabs.automorphicSignature.AUTSecretKey;
import fceds.tabs.automorphicSignature.AUTSignature;
import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;
import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TABSSecretKey implements Serializable {
    private transient AUTPublicSecretKey autPublicSecretKey;
    private AUTSecretKey autSecretKey;
    private transient Element Kid;
    byte[] KidByte;
    private AUTSignature autSignature;
    private transient Map<String, Element> skEi;
    byte[][] skEiByte;
    private transient Map<String, Element> skGi;
    byte[][] skGiByte;
    private transient String[] userAttr;
    public TABSSecretKey(AUTPublicSecretKey autPublicSecretKey,Element Kid, AUTSignature autSignature, Map<String, Element> skEi, Map<String, Element> skGi, String[] userAttr) {
        this.autPublicSecretKey = autPublicSecretKey;
        this.autSecretKey = this.autPublicSecretKey.getAutSecretKey();
        this.Kid = Kid;
        this.KidByte = this.Kid.toBytes();
        this.autSignature = autSignature;
        this.skEi = skEi;
        this.skEiByte = new byte[this.skEi.size()][];
        int i=0;
        for(String attr:this.skEi.keySet()){
            this.skEiByte[i++] = this.skEi.get(attr).toBytes();
        }
        this.skGi = skGi;
        this.skGiByte = new byte[this.skGi.size()][];
        i=0;
        for(String attr:this.skGi.keySet()){
            this.skGiByte[i++] = this.skGi.get(attr).toBytes();
        }
        this.userAttr = userAttr;
    }

    public TABSSecretKey(Element Kid, AUTSignature autSignature, Map<String, Element> skEi, Map<String, Element> skGi, String[] userAttr) {
        this.Kid = Kid;
        this.KidByte = this.Kid.toBytes();
        this.autSignature = autSignature;
        this.skEi = skEi;
        int i=0;
        for(String attr:this.skEi.keySet()){
            this.skEiByte[i++] = this.skEi.get(attr).toBytes();
        }
        this.skGi = skGi;
        i=0;
        for(String attr:this.skGi.keySet()){
            this.skGiByte[i++] = this.skGi.get(attr).toBytes();
        }
        this.userAttr = userAttr;
    }
}
