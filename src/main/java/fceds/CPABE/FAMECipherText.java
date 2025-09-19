package fceds.CPABE;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class FAMECipherText  implements CipherParameters, Serializable {
    private transient ArrayList<Element> C_0;
    byte[][] C_0Byte;
    private transient Map<String, ArrayList<Element>> C;

    private transient Element Cp;
    byte[] CpByte;

    private transient byte[] aesBuf;//AES cipherText
    private transient Element aesKey;
    private transient String policy_str;
    private transient Element h_cca; //for cca security
    byte[] h_ccaByte;

    public void setC_0(ArrayList<Element> C_0){
        this.C_0 =C_0;
        this.C_0Byte = new byte[this.C_0.size()][];
        for(int i=0;i<this.C_0.size();i++){
            this.C_0Byte[i] = this.C_0.get(i).toBytes();
        }
    }
    public void setC(Map<String, ArrayList<Element>> C){
        this.C = C;
        
    }

    public void setCp(Element Cp){
        this.Cp =Cp;
        this.CpByte = this.Cp.toBytes();
    }
}
