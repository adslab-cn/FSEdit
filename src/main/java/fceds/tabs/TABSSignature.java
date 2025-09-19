package fceds.tabs;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.DLIN.TABS_DLIN_Temp;
import fceds.tabs.SubGD.NIZK_Temp;
import fceds.tabs.automorphicSignature.AUTSignature;
import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;
import java.util.ArrayList;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TABSSignature implements Serializable {
    private transient Element sigma_1;
    byte[] sigma_1Byte;
    private transient Element sigma_2;
    byte[] sigma_2Byte;
    private transient Element sigma_3;
    byte[] sigma_3Byte;
    private transient ArrayList<Element> Ci;
    byte[][] CiByte;
    private transient ArrayList<Element> PIi;
    byte[][] PIiByte;
    private transient Element Kid;
    byte[] KidByte;
    private AUTSignature sigma_Kid;

    //used for nizk
    private NIZK_Temp nizk_temp;
    private TABS_DLIN_Temp nizk_temp_prime;

    public void setSigma_1(Element sigma_1) {
        this.sigma_1 = sigma_1;
        this.sigma_1Byte = this.sigma_1.toBytes();
    }

    public void setSigma_2(Element sigma_2) {
        this.sigma_2 = sigma_2;
        this.sigma_2Byte = this.sigma_2.toBytes();
    }

    public void setSigma_3(Element sigma_3) {
        this.sigma_3 = sigma_3;
        this.sigma_3Byte = this.sigma_3.toBytes();
    }

    public void setCi(ArrayList<Element> Ci) {
        this.Ci = Ci;
        this.CiByte = new byte[this.Ci.size()][];
        for (int i = 0; i < this.Ci.size(); i++) {
            this.CiByte[i] = this.Ci.get(i).toBytes();
        }
    }

    public void setPIi(ArrayList<Element> PIi) {
        this.PIi = PIi;
        this.PIiByte = new byte[this.PIi.size()][];
        for (int i = 0; i < this.PIi.size(); i++) {
            this.PIiByte[i] = this.PIi.get(i).toBytes();
        }
    }

    public void setKid(Element Kid) {
        this.Kid = Kid;
        this.KidByte = this.Kid.toBytes();
    }

}
