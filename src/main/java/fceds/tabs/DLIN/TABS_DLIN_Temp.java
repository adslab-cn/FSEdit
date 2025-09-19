package fceds.tabs.DLIN;

import lombok.Getter;

import java.io.Serializable;
import java.util.List;

@Getter
public class TABS_DLIN_Temp implements Serializable {
    List<Statement> statements_PPE;
    List<SingleProof_DLIN> proofs_PPE;
    List<Statement> statements_QE;// statement for lamda
    List<SingleProof_DLIN> proofs_QE;
    List<Statement> statements_QE_1;// statement for lamda
    List<SingleProof_DLIN> proofs_QE_1;
    public TABS_DLIN_Temp(List<Statement> statements_PPE, List<SingleProof_DLIN> proofs_PPE, List<Statement> statements_QE,
                     List<SingleProof_DLIN> proofs_QE, List<Statement> statements_QE_1, List<SingleProof_DLIN> proofs_QE_1){

        this.statements_PPE = statements_PPE;
        this.proofs_PPE =proofs_PPE;
        this.statements_QE = statements_QE;
        this.proofs_QE = proofs_QE;
        this.statements_QE_1 =statements_QE_1;
        this.proofs_QE_1 =proofs_QE_1;
    }
}
